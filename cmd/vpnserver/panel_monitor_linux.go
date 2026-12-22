package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/soways11/masquevpn/internal/client"
	"github.com/soways11/masquevpn/internal/config"
	"github.com/soways11/masquevpn/internal/netsetup"
	"github.com/soways11/masquevpn/internal/tun"
	"github.com/soways11/masquevpn/internal/tunnel"
	"golang.org/x/sys/unix"
)

func totals(days map[string]int64, now time.Time) (today, week, month int64) {
	now = now.UTC()
	date := now.Format(time.DateOnly)
	first := now.AddDate(0, 0, -6).Format(time.DateOnly)
	for d, n := range days {
		if d > date {
			continue
		}
		if d == date {
			today += n
		}
		if d >= first {
			week += n
		}
		if strings.HasPrefix(d, date[:7]) {
			month += n
		}
	}
	return
}
func (p *panel) relayStats() {
	t := p.status.Traffic
	p.print("Адреса %v · переподключений %d", p.status.Relay, p.status.Reconnects)
	p.print("Вход %s (%d пакетов) · выход %s (%d пакетов)", size(int64(t.BytesIn)), t.PacketsIn, size(int64(t.BytesOut)), t.PacketsOut)
	p.print("Отброшено на входе %d · отклонено на выходе %d · очередь %d", t.DroppedIn, t.RejectedOut, t.QueueDrop)
}
func (p *panel) statsMenu() error {
	n, e := p.choose("Статистика", "Скорость и подключения до Ctrl+C", "Расход по дням", "Расход по клиентам", "Счётчики QUIC", "Процесс сервера", "События переподключения")
	if n == 0 || e != nil {
		return e
	}
	if n == 3 {
		return p.clientAction(1)
	}
	if n == 6 {
		return p.show("journalctl", "-u", "masquevpn", "--no-pager", "-n", "50", "--grep", "восстановлен|переподключение|недоступен")
	}
	if !p.online {
		return errors.New("нет связи со службой")
	}
	switch n {
	case 1:
		return p.monitor()
	case 2:
		now := time.Now().UTC()
		day, week, month := totals(p.status.Daily, now)
		p.print("Сегодня %s · 7 дней %s · с начала месяца %s · UTC", size(day), size(week), size(month))
		for i := 0; i < 62; i++ {
			d := now.AddDate(0, 0, -i).Format(time.DateOnly)
			if v, ok := p.status.Daily[d]; ok {
				p.print("%s  %s", d, size(v))
			}
		}
	case 4:
		p.relayStats()
	case 5:
		return p.show("ps", "-p", strconv.Itoa(p.status.PID), "-o", "pid,etime,pcpu,pmem,rss,nlwp,comm")
	}
	return nil
}
func (p *panel) monitor() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	read := func(kind string) (int64, error) {
		b, e := os.ReadFile("/sys/class/net/" + p.cfg.TUN.Name + "/statistics/" + kind + "_bytes")
		if e != nil {
			return 0, e
		}
		return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	var in, out int64
	var last time.Time
	for {
		rx, e := read("rx")
		if e != nil {
			return e
		}
		tx, e := read("tx")
		if e != nil {
			return e
		}
		now := time.Now()
		if !last.IsZero() {
			st, e := control(panelSocket, "live", "")
			if e != nil {
				return e
			}
			rate := func(n int64) string { return size(int64(float64(max(n, int64(0))) / now.Sub(last).Seconds())) }
			p.print("%s · клиентов %d · TUN RX %s/с · TX %s/с", now.Format(time.TimeOnly), len(st.Active), rate(rx-in), rate(tx-out))
		}
		last, in, out = now, rx, tx
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
func followJournal(args []string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", append(args, "-f")...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	e := cmd.Run()
	if ctx.Err() != nil {
		return nil
	}
	return e
}
func (p *panel) routes() error {
	if p.cfg == nil {
		return errors.New("проверьте server.json")
	}
	_, e := os.Stat(relayFile)
	if os.IsNotExist(e) {
		return p.show("ip", "-br", "addr")
	}
	if e != nil {
		return e
	}
	var issues []error
	for _, family := range []string{"-4", "-6"} {
		rules, er := command("ip", family, "rule", "show")
		routes, et := command("ip", family, "route", "show", "table", "7444")
		p.print("ip %s\n%s\n%s", family, rules, routes)
		var input, mark bool
		for _, line := range strings.Split(rules, "\n") {
			if strings.HasPrefix(line, "7438:") && strings.Contains(line, "lookup 7444") {
				input = input || strings.Contains(line, "iif "+p.cfg.TUN.Name+" ")
				mark = mark || strings.Contains(line, "fwmark 0x7444")
			}
		}
		if er != nil || et != nil || !input || !mark || !strings.Contains(routes, "default dev masquevpn-out") || !strings.Contains(routes, "dev "+p.cfg.TUN.Name) {
			issues = append(issues, fmt.Errorf("проверьте правила и таблицу 7444 для ip %s", family))
		}
	}
	return errors.Join(issues...)
}
func (p *panel) diagMenu() error {
	n, e := p.choose("Диагностика", "Проверить конфигурацию", "Интерфейсы и IP forwarding", "UDP-порты", "Маршруты IPv4 и IPv6", "Правила nftables", "Проверить адреса выхода", "Собрать отчёт с журналом", "Перезапустить и восстановить сеть", "Получить ссылку из реестра")
	if n == 0 || e != nil {
		return e
	}
	switch n {
	case 1:
		if e = checkInstalled(); e == nil {
			p.print("Конфигурация в порядке")
		}
		return e
	case 2:
		if e = p.show("ip", "-br", "addr"); e != nil {
			return e
		}
		return p.show("sysctl", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")
	case 3:
		return p.show("ss", "-lnup")
	case 4:
		return p.routes()
	case 5:
		return p.show("nft", "list", "ruleset")
	case 6:
		var v4, v6 bool
		for _, a := range p.status.Relay {
			v4 = v4 || a.Addr().Is4()
			v6 = v6 || a.Addr().Is6()
		}
		p.print("Адреса туннеля %v", p.status.Relay)
		if !v4 || !v6 {
			return errors.New("нет обоих адресов QUIC-выхода. Проверьте соединение и пулы на выходном VPS")
		}
	case 7:
		p.print("В отчёте могут быть персональные данные. Проверьте его перед отправкой.")
		return p.show("sh", toolsDir+"/diag.sh")
	case 8:
		return p.service("restart")
	case 9:
		if p.cfg == nil {
			return errors.New("проверьте server.json")
		}
		return p.clientAction(4)
	}
	return nil
}

// Test a separate session to the exit. Never change host routes or DNS.
// Only child processes started on the isolated thread use the new namespace.
func (p *panel) testExit() error {
	cfg, e := loadRelay(relayFile)
	if e != nil {
		return e
	}
	if e = p.confirm("Открыть дополнительную сессию на выходе и проверить HTTPS и ping через Cloudflare?"); e != nil {
		return e
	}
	cfg.NoReconnect = true
	// A lease belongs to the client/device pair. Reusing the relay's
	// device ID would redirect live replies into this diagnostic session.
	d, e := client.NewDialer(cfg, client.Options{DeviceID: config.DeviceID() + "/panel-test"})
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	sess, e := d.OpenSession(ctx, nil)
	if e != nil {
		return e
	}
	defer sess.Close()
	result := make(chan error, 1)
	go func() {
		// Go retires a locked thread when its goroutine exits.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			result <- err
			return
		}
		result <- func() error {
			dev, e := tun.Open("test0", 1280)
			if e != nil {
				return e
			}
			defer dev.Close()
			if e = netsetup.ConfigureInterface(dev.Name(), 1280, sess.Prefixes()); e != nil {
				return e
			}
			var routes []netip.Prefix
			for _, a := range sess.Prefixes() {
				routes = append(routes, netip.PrefixFrom(a.Addr(), 0).Masked())
			}
			if e = netsetup.AddRoutes(dev.Name(), routes); e != nil {
				return e
			}
			go tunnel.RunClient(ctx, dev, sess, tunnel.ClientOptions{})
			var issues []error
			for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
				s, e := command("curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "7", "https://"+urlIP(ip)+"/cdn-cgi/trace")
				if e != nil {
					issues = append(issues, e)
				} else {
					var found bool
					for _, line := range strings.Split(s, "\n") {
						if raw, ok := strings.CutPrefix(line, "ip="); ok {
							if a, e := netip.ParseAddr(raw); e == nil {
								found = true
								p.print("Внешний IP выхода %s", a)
							}
						}
					}
					if !found {
						issues = append(issues, errors.New("нет адреса в ответе Cloudflare"))
					}
				}
				if e = p.show("ping", "-n", "-c", "2", "-w", "4", ip); e != nil {
					issues = append(issues, e)
				}
			}
			return errors.Join(issues...)
		}()
	}()
	return <-result
}
func urlIP(ip string) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]"
	}
	return ip
}
