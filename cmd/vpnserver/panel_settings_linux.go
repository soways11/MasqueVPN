package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/soways11/masquevpn/internal/config"
	"github.com/soways11/masquevpn/internal/masque"
)

func validHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-') {
				return false
			}
		}
	}
	return true
}
func validContact(addr string) bool {
	a, e := mail.ParseAddress(addr)
	if e != nil || a.Address != addr {
		return false
	}
	_, domain, _ := strings.Cut(strings.ToLower(addr), "@")
	return validHost(domain) && domain != "example.com" && domain != "example.org" && domain != "example.net"
}
func (p *panel) change(patch map[string]any) error {
	if p.cfg == nil {
		return errors.New("проверьте server.json")
	}
	raw, e := os.ReadFile(serverFile)
	if e != nil {
		return e
	}
	m, e := object(raw)
	if e != nil {
		return e
	}
	for key, val := range patch {
		parent := m
		if first, second, ok := strings.Cut(key, "."); ok {
			parent, _ = m[first].(map[string]any)
			if parent == nil {
				parent = map[string]any{}
				m[first] = parent
			}
			key = second
		}
		if val == nil {
			delete(parent, key)
		} else {
			parent[key] = val
		}
	}
	data, e := json.MarshalIndent(m, "", "  ")
	if e != nil {
		return e
	}
	return p.applyConfig(data)
}
func (p *panel) applyConfig(data []byte) error {
	var c config.Server
	if e := json.Unmarshal(data, &c); e != nil {
		return e
	}
	c.Defaults()
	if e := c.Validate(); e != nil {
		return e
	}
	if c.Pool6 == "" || c.TUN.MTU < 1280 {
		return errors.New("для IPv6 требуется pool6 и MTU не меньше 1280")
	}
	prefixes, e := c.Pools()
	if e != nil {
		return e
	}
	for _, prefix := range prefixes {
		if _, e = masque.NewIPPool(prefix); e != nil {
			return e
		}
	}
	if _, e = os.Stat(relayFile); e == nil {
		if e = checkRelayServer(&c); e != nil {
			return e
		}
	}
	return p.apply(map[string][]byte{serverFile: append(data, '\n')}, false)
}

func (p *panel) serverMenu() error {
	n, e := p.choose("Сервер", "Запустить", "Остановить", "Перезапустить", "Состояние службы", "Включить автозапуск", "Отключить автозапуск", "Максимум сессий", "Сессий с одного IP", "Таймаут простоя", "Конфигурация без ключей")
	if e != nil || n == 0 {
		return e
	}
	if n <= 6 {
		return p.service([]string{"", "start", "stop", "restart", "status", "enable", "disable"}[n])
	}
	if n == 10 {
		b, e := os.ReadFile(serverFile)
		if e != nil {
			return e
		}
		m, e := object(b)
		if e != nil {
			return e
		}
		for _, k := range []string{"auth_key", "auth_header", "fallback_proxy"} {
			delete(m, k)
		}
		if f, ok := m["fallback_site"].(map[string]any); ok {
			delete(f, "seed")
		}
		b, e = json.MarshalIndent(m, "", "  ")
		p.print("%s", b)
		return e
	}
	if n == 9 {
		s, e := p.ask("Таймаут, например 30m или 0s для отключения ›")
		if e != nil {
			return e
		}
		d, e := time.ParseDuration(s)
		if e != nil || d < 0 {
			return errors.New("нужна длительность от 0s")
		}
		return p.change(map[string]any{"limits.idle_timeout": d.String()})
	}
	v, e := p.number("Лимит, 0 — без ограничения", 0, 1000000)
	if e != nil {
		return e
	}
	k := "limits.max_sessions"
	if n == 8 {
		k += "_per_ip"
	}
	return p.change(map[string]any{k: v})
}

func (p *panel) networkMenu() error {
	n, e := p.choose("Настройки сети", "UDP-порты · первый основной, остальные запасные", "Вернуть стандартные порты", "MTU", "Подсеть IPv4", "Подсеть IPv6", "DNS для выдаваемых профилей", "Занятые порты", "Правила nftables", "Маршруты и правила", "Восстановить сеть перезапуском")
	if e != nil || n == 0 {
		return e
	}
	switch n {
	case 1, 2:
		s := "default"
		if n == 1 {
			s, e = p.ask("Порты через запятую ›")
			if e != nil {
				return e
			}
		}
		ports, e := config.ParsePorts(s)
		if e != nil {
			return e
		}
		raw, e := os.ReadFile(serverFile)
		if e != nil {
			return e
		}
		b, e := setPortsJSON(raw, ports)
		if e != nil {
			return e
		}
		p.print("Новые UDP-порты %v. Откройте их в файрволах и заново выдайте ссылки.", ports)
		return p.applyConfig(b)
	case 3:
		v, e := p.number("MTU", 1280, 9000)
		if e != nil {
			return e
		}
		return p.change(map[string]any{"tun.mtu": v})
	case 4, 5:
		s, e := p.ask("Новая подсеть в формате CIDR ›")
		if e != nil {
			return e
		}
		ip, e := netip.ParsePrefix(s)
		if e != nil || ip.Addr().Is4() != (n == 4) || ip.Addr().Is4In6() || ip != ip.Masked() || !ip.Addr().IsGlobalUnicast() {
			return errors.New("проверьте версию IP и адрес сети")
		}
		k := "pool4"
		if n == 5 {
			k = "pool6"
		}
		return p.change(map[string]any{k: s})
	case 6:
		return p.editDNS()
	case 7:
		return p.show("ss", "-lntup")
	case 8:
		return p.show("nft", "list", "ruleset")
	case 9:
		return p.routes()
	case 10:
		return p.service("restart")
	}
	return nil
}
func (p *panel) relayMenu() error {
	n, e := p.choose("Межсерверный туннель", "Подключить или заменить выход", "Вернуть прямой выход", "Переподключиться без перезапуска VPN", "Проверить соединение и задержку", "Проверить маршруты IPv4 и IPv6", "Счётчики туннеля", "Выдать доступ другому VPS", "Проверить внешний IP и ICMP через туннель")
	if e != nil || n == 0 {
		return e
	}
	switch n {
	case 1:
		raw, e := p.secret()
		if e != nil {
			return e
		}
		cfg, e := parseQUICEgress(strings.NewReader(raw), p.host)
		if e != nil {
			return errors.New("неверный профиль выхода или указан этот же сервер")
		}
		if e = checkRelayServer(p.cfg); e != nil {
			return e
		}
		b, e := json.MarshalIndent(cfg, "", "  ")
		if e != nil {
			return e
		}
		p.print("Выход VPN через %s. Проверьте, что этот VPS не использует нас как выход.", clean(cfg.Server))
		return p.apply(map[string][]byte{relayFile: b}, false)
	case 2:
		if _, e = os.Stat(relayFile); e != nil {
			return errors.New("выход через второй сервер не настроен")
		}
		if e = checkIPv6Network(false); e != nil {
			return e
		}
		if e = p.confirm("Клиенты начнут выходить в интернет с IP этого VPS. Отключить QUIC-выход?"); e != nil {
			return e
		}
		return p.apply(map[string][]byte{relayFile: nil}, false)
	case 3:
		if e = p.confirm("Переподключить выход? Трафик кратковременно прервётся."); e != nil {
			return e
		}
		_, e = control(panelSocket, "reconnect", "")
		return e
	case 4:
		s, e := control(panelSocket, "probe", "")
		if e != nil {
			return e
		}
		p.print("QUIC · ответ за %s · выданы %v", s.Probe.Round(time.Millisecond), s.Relay)
	case 5:
		return p.routes()
	case 6:
		p.relayStats()
	case 7:
		return p.clientAction(3)
	case 8:
		return p.testExit()
	}
	return nil
}
func (p *panel) certMenu() error {
	n, e := p.choose("Домен и сертификаты", "Сертификат и срок действия", "Изменить домен", "Настроить рабочий Let's Encrypt", "Подключить файлы сертификата и ключа", "Изменить почту Let's Encrypt", "DNS-записи домена", "Проверить HTTPS и имя сертификата", "Повторить запрос ACME при запуске")
	if e != nil || n == 0 {
		return e
	}
	switch n {
	case 1:
		if p.cfg.ACME.Enabled() {
			p.print("ACME · %v · контакт %s", p.cfg.ACME.Domains, clean(p.cfg.ACME.Email))
		} else {
			p.print("Файл %s", clean(p.cfg.CertFile))
		}
		if p.status.CertificateUntil.IsZero() {
			return errors.New("служба не сообщила действующий сертификат")
		}
		p.print("Имя %s · до %s · осталось %d дней", clean(p.status.Host), p.status.CertificateUntil.Format(time.DateTime), int(time.Until(p.status.CertificateUntil).Hours()/24))
	case 2, 3, 4:
		name, e := p.ask("Домен (Enter — оставить текущий) ›")
		if e != nil {
			return e
		}
		if name == "" {
			name = p.host
		}
		if !validHost(name) {
			return errors.New("неверный домен")
		}
		patch := map[string]any{"fallback_site.contact": "hello@" + name, "fallback_site.host": name}
		if n == 4 || n == 2 && !p.cfg.ACME.Enabled() {
			cert, key := p.cfg.CertFile, p.cfg.KeyFile
			if n == 4 {
				cert, e = p.ask("Полный путь к fullchain.pem ›")
				if e != nil {
					return e
				}
				key, e = p.ask("Полный путь к privkey.pem ›")
				if e != nil {
					return e
				}
			}
			if !filepath.IsAbs(cert) || !filepath.IsAbs(key) {
				return errors.New("нужны абсолютные пути")
			}
			pair, e := tls.LoadX509KeyPair(cert, key)
			if e != nil {
				return e
			}
			leaf, e := x509.ParseCertificate(pair.Certificate[0])
			if e != nil {
				return e
			}
			if e = leaf.VerifyHostname(name); e != nil {
				return e
			}
			if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
				return errors.New("сертификат вне срока действия")
			}
			patch["cert_file"] = cert
			patch["key_file"] = key
			patch["acme"] = nil
			patch["tcp.disabled"] = true
		} else {
			domains := append([]string(nil), p.cfg.ACME.Domains...)
			if len(domains) == 0 {
				domains = []string{name}
			} else {
				domains[0] = name
			}
			patch["acme.domains"] = domains
			if n == 3 {
				email, e := p.ask("Действующая почта Let's Encrypt ›")
				if e != nil {
					return e
				}
				if !validContact(email) {
					return errors.New("неверная почта")
				}
				patch["acme.email"] = email
				patch["acme.directory_url"] = nil
				patch["tcp.disabled"] = false
				patch["tcp.listen"] = ":443"
				patch["cert_file"] = nil
				patch["key_file"] = nil
				p.print("Для выпуска сертификата потребуется свободный TCP/443 и DNS этого VPS.")
			}
		}
		return p.change(patch)
	case 5:
		if !p.cfg.ACME.Enabled() {
			return errors.New("ACME не настроен")
		}
		email, e := p.ask("Новая почта для регистрации ACME ›")
		if e != nil {
			return e
		}
		if !validContact(email) {
			return errors.New("некорректная почта или пример вместо адреса")
		}
		return p.change(map[string]any{"acme.email": email})
	case 6:
		if !validHost(p.host) {
			return errors.New("неизвестный домен")
		}
		return p.show("getent", "ahosts", p.host)
	case 7:
		if !validHost(p.host) {
			return errors.New("неизвестный домен")
		}
		return p.show("curl", "-q", "--noproxy", "*", "-fsSI", "--max-time", "8", "--resolve", p.host+":443:127.0.0.1", "https://"+p.host+"/")
	case 8:
		return p.service("restart")
	}
	return nil
}

func (p *panel) logsMenu() error {
	n, e := p.choose("Журнал", "Последние 50 событий", "Последние 200 событий", "Наблюдать до Ctrl+C", "Ошибки и предупреждения", "Сессии клиентов", "Межсерверный туннель", "Сертификаты", "Уровень логирования", "Экспорт очищенного журнала")
	if n == 0 || e != nil {
		return e
	}
	if n == 8 {
		levels := []string{"debug", "info", "warn", "error"}
		i, e := p.choose("Уровень", levels...)
		if e != nil || i == 0 {
			return e
		}
		return p.change(map[string]any{"log_level": levels[i-1]})
	}
	args := []string{"-u", "masquevpn", "--no-pager", "-n"}
	if n == 1 {
		args = append(args, "50")
	} else {
		args = append(args, "200")
	}
	switch n {
	case 3:
		return followJournal(args)
	case 4:
		args = append(args, "--grep", "WARN|ERROR|ошиб")
	case 5:
		args = append(args, "--grep", "сесси|клиент")
	case 6:
		args = append(args, "--grep", "QUIC-выход|соединение восстановлено|переподключение")
	case 7:
		args = append(args, "--grep", "ACME|TLS|сертификат")
	case 9:
		s, e := command("journalctl", args...)
		if e != nil {
			return e
		}
		s = regexp.MustCompile(`(?i)(?:masquevpn|govpn)://\S+|[A-Za-z0-9+/_-]{40,}={0,2}|[\w.+-]+@[\w.-]+`).ReplaceAllString(s, "[скрыто]")
		path := "/root/masquevpn-journal-" + strconv.FormatInt(time.Now().Unix(), 10) + ".log"
		if e = atomicFile(path, []byte(s), 0600); e != nil {
			return e
		}
		p.print("Файл %s · перед отправкой проверьте IP и домены", path)
		return nil
	}
	return p.show("journalctl", args...)
}
