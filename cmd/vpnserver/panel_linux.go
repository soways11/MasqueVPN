package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/soways11/masquevpn/internal/clients"
	"github.com/soways11/masquevpn/internal/config"
	"github.com/soways11/masquevpn/internal/version"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	serverFile  = "/etc/masquevpn/server.json"
	relayFile   = "/etc/masquevpn/relay.json"
	serviceFile = "/etc/systemd/system/masquevpn.service"
	serverBin   = "/usr/local/bin/vpnserver"
	toolsDir    = "/usr/local/lib/masquevpn"
	backupDir   = "/var/lib/masquevpn/backups"
	prefsFile   = "/etc/masquevpn/panel.json"
)

type panel struct {
	in         *bufio.Scanner
	out        io.Writer
	tty, color bool
	cfg        *config.Server
	host       string
	status     runtimeStatus
	online     bool
}

func panelCommand(args []string) int {
	action := ""
	if len(args) > 0 {
		action = args[0]
	}
	if action == "file-tls" && len(args) == 2 {
		c, e := config.LoadServer(args[1])
		if e == nil && !c.ACME.Enabled() && c.CertFile != "" && c.KeyFile != "" && c.TCP.Disabled {
			return 0
		}
		return 1
	}
	if len(args) > 1 {
		return 2
	}
	switch action {
	case "-version", "--version", "version":
		fmt.Println("panel-masquevpn", version.Version)
		return 0
	case "-h", "--help", "help":
		fmt.Println("panel-masquevpn [status | backup | version] • управление локальным сервером от root")
		return 0
	case "", "status", "backup", "ready":
	default:
		fmt.Fprintln(os.Stderr, "Неизвестная команда. panel-masquevpn --help")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Нужны права root. Запустите sudo panel-masquevpn")
		return 1
	}
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("SYSTEMD_PAGER", "cat")
	unix.Umask(0077)
	if action == "ready" {
		st, err := control(panelSocket, "ready", "")
		if err != nil || !st.CertificateUntil.After(time.Now()) {
			return 1
		}
		fmt.Println(st.CertificateUntil.Format(time.DateOnly))
		return 0
	}
	p := &panel{in: bufio.NewScanner(os.Stdin), out: os.Stdout, tty: term.IsTerminal(0), color: term.IsTerminal(1) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"}
	if action == "status" {
		p.dashboard()
		if !p.online {
			return 1
		}
		return 0
	}
	lock, err := os.OpenFile("/run/panel-masquevpn.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		fmt.Fprintln(os.Stderr, "Панель уже открыта")
		return 1
	}
	if action == "backup" {
		p.cfg, _ = config.LoadServer(serverFile)
		if err = p.backup("daily"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if err = p.run(); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}
func (p *panel) print(format string, a ...any) { fmt.Fprintf(p.out, format+"\n", a...) }
func (p *panel) title(s string) {
	if p.color {
		p.print("\033[1;36m━━ %s ━━\033[0m", s)
	} else {
		p.print("\n━━ %s ━━", s)
	}
}
func (p *panel) ask(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt+" ")
	if !p.in.Scan() {
		if p.in.Err() != nil {
			return "", p.in.Err()
		}
		return "", io.EOF
	}
	return strings.TrimSpace(p.in.Text()), nil
}
func (p *panel) secret() (string, error) {
	const prompt = "Вставьте ссылку masquevpn:// или однострочный JSON выхода"
	if !p.tty {
		return p.ask(prompt)
	}
	p.print("%s (ввод скрыт)", prompt)
	b, e := term.ReadPassword(0)
	p.print("")
	return strings.TrimSpace(string(b)), e
}
func (p *panel) choose(title string, items ...string) (int, error) {
	p.title(title)
	for i, label := range items {
		p.print(" %2d   %s", i+1, clean(label))
	}
	back := "Назад"
	if title == "Главное меню" {
		back = "Выход"
	}
	p.print("  0   %s", back)
	for {
		s, e := p.ask("Номер ›")
		if e != nil {
			return 0, e
		}
		n, e := strconv.Atoi(s)
		if e == nil && n >= 0 && n <= len(items) {
			return n, nil
		}
		p.print("Введите число от 0 до %d.", len(items))
	}
}

var cancelled = errors.New("отменено")

func (p *panel) confirm(what string) error {
	s, e := p.ask(what + " [да/Нет]")
	if e != nil {
		return e
	}
	switch strings.ToLower(s) {
	case "да", "д", "y", "yes":
		return nil
	}
	return cancelled
}
func (p *panel) number(label string, lo, hi int) (int, error) {
	s, e := p.ask(fmt.Sprintf("%s (%d…%d)", label, lo, hi))
	if e != nil {
		return 0, e
	}
	n, e := strconv.Atoi(s)
	if e != nil || n < lo || n > hi {
		return 0, errors.New("число вне допустимого диапазона")
	}
	return n, nil
}
func (p *panel) run() error {
	for {
		p.dashboard()
		n, e := p.choose("Главное меню", "Клиенты", "Сервер", "Сеть и UDP-порты", "Межсерверный туннель QUIC", "Домен и сертификаты", "Статистика и мониторинг", "Диагностика и восстановление", "Журналы", "Резервные копии", "Обновление и откат", "Удаление MasqueVPN")
		if e != nil || n == 0 {
			return e
		}
		if p.cfg == nil && n != 2 && n != 7 && n != 8 && n != 9 && n != 10 && n != 11 {
			p.print("Сначала восстановите server.json в разделе 9.")
			continue
		}
		e = []func() error{p.clientMenu, p.serverMenu, p.networkMenu, p.relayMenu, p.certMenu, p.statsMenu, p.diagMenu, p.logsMenu, p.backupsMenu, p.updateMenu, p.uninstall}[n-1]()
		if errors.Is(e, io.EOF) {
			return e
		}
		if e != nil {
			p.print("• %s", clean(e.Error()))
		}
	}
}
func (p *panel) dashboard() {
	p.title("MasqueVPN  ·  " + version.Version)
	var err error
	p.status, err = control(panelSocket, "status", "")
	p.online = err == nil
	if p.online {
		p.print("Служба    работает · PID %d · сервер %s", p.status.PID, p.status.Version)
	} else {
		state, _ := command("systemctl", "is-active", "masquevpn")
		p.print("Служба    %s · нет связи с локальной панелью", clean(state))
	}
	p.cfg, err = config.LoadServer(serverFile)
	if err != nil {
		p.print("Конфигурация недоступна. Проверьте разделы 7 и 9.")
		return
	}
	p.host = serverHost(p.cfg)
	ports, _ := p.cfg.UDPPorts()
	p.print("Домен     %s   UDP %s", clean(p.host), joinInts(ports, ", "))
	p.print("Пулы      %s  %s   MTU %d", p.cfg.Pool4, p.cfg.Pool6, p.cfg.TUN.MTU)
	if _, e := os.Stat(relayFile); os.IsNotExist(e) {
		p.print("Выход     напрямую")
	} else if r, e := loadRelay(relayFile); e != nil {
		p.print("Выход     ошибка relay.json")
	} else {
		state := "ожидание соединения"
		if !p.online {
			state = "нет данных"
		} else if len(p.status.Relay) > 0 {
			state = fmt.Sprint(p.status.Relay)
		}
		p.print("QUIC      %s · %s", clean(r.Server), state)
	}
	if p.cfg.ClientsFile != "" {
		if r, e := clients.Open(p.cfg.ClientsFile); e == nil {
			live := "—"
			if p.online {
				live = strconv.Itoa(len(p.status.Active))
			}
			p.print("Клиенты   %s онлайн / %d всего", live, r.Len())
		} else {
			p.print("Ошибка чтения реестра")
		}
	}
	if !p.status.CertificateUntil.IsZero() {
		p.print("TLS       до %s", p.status.CertificateUntil.Format(time.DateTime))
	} else if p.online {
		p.print("TLS       сертификат пока не получен")
	}
	if len(p.status.Daily) > 0 {
		_, _, month := totals(p.status.Daily, time.Now())
		p.print("За месяц  %s (учёт с версии 1.4)", size(month))
	}
}
func serverHost(c *config.Server) string {
	if c.ACME.Enabled() {
		return c.ACME.Domains[0]
	}
	if c.FallbackSite.Host != "" {
		return c.FallbackSite.Host
	}
	if _, host, ok := strings.Cut(c.FallbackSite.Contact, "@"); ok {
		return host
	}
	if pair, e := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); e == nil {
		return certHost(&pair)
	}
	return ""
}

func command(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	data, e := cmd.CombinedOutput()
	s := strings.TrimSpace(string(data))
	if ctx.Err() != nil {
		return s, ctx.Err()
	}
	if e != nil {
		return s, fmt.Errorf("%s: %w %s", name, e, clean(s))
	}
	return s, nil
}
func (p *panel) show(name string, args ...string) error {
	s, e := command(name, args...)
	if s != "" {
		p.print("%s", s)
	}
	return e
}
func (p *panel) service(action string) error {
	if action == "stop" || action == "restart" || action == "disable" {
		if e := p.confirm("Применить systemctl " + action + " masquevpn?"); e != nil {
			return e
		}
	}
	if action == "restart" || action == "start" {
		if e := checkInstalled(); e != nil {
			return e
		}
	}
	if e := p.show("systemctl", action, "masquevpn"); e != nil {
		return e
	}
	if action == "start" || action == "restart" {
		return waitReady(false, false)
	}
	return nil
}
func checkInstalled() error {
	args := []string{"-config", serverFile, "-check"}
	if _, e := os.Stat(relayFile); e == nil {
		args = append(args, "-upstream-quic", relayFile)
	} else if !os.IsNotExist(e) {
		return e
	}
	_, e := command(serverBin, args...)
	return e
}
func waitReady(needRelay, needCert bool) error {
	timeout := 10 * time.Second
	if needRelay {
		timeout = 35 * time.Second
	}
	if needCert {
		timeout = 95 * time.Second
	}
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		st, e := control(panelSocket, "ready", "")
		if e == nil && (!needRelay || len(st.Relay) > 0) && (!needCert || st.CertificateUntil.After(time.Now())) {
			time.Sleep(600 * time.Millisecond)
			after, e := control(panelSocket, "ready", "")
			if e == nil && after.PID == st.PID && (!needRelay || len(after.Relay) > 0) && (!needCert || after.CertificateUntil.After(time.Now())) {
				return nil
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	return errors.New("сервер, сертификат или QUIC-выход не подтвердили готовность. Проверьте журнал")
}
func atomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".panel-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func object(b []byte) (map[string]any, error) {
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e := d.Decode(&m); e != nil {
		return nil, e
	}
	if m == nil {
		return nil, errors.New("пустая конфигурация")
	}
	return m, nil
}
