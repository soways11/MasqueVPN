package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/soways11/masquevpn/internal/clients"
	"github.com/soways11/masquevpn/internal/config"
)

type panelPrefs struct {
	DNS []string `json:"dns,omitempty"`
}

func prefs() (x panelPrefs) {
	b, _ := os.ReadFile(prefsFile)
	_ = json.Unmarshal(b, &x)
	return
}
func (p *panel) clientMenu() error {
	n, e := p.choose("Клиенты", "Все клиенты", "Сейчас онлайн", "Создать клиента", "Ссылка подключения", "QR-код", "JSON-конфиг", "Переименовать", "Квота трафика", "Срок действия", "Лимит сессий", "Сброс расхода за период", "Заблокировать / разблокировать", "Отключить сессии", "Перевыпустить ключ", "Удалить клиента", "Ограничение скорости")
	if e != nil || n == 0 {
		return e
	}
	return p.clientAction(n)
}
func (p *panel) clientAction(n int) error {
	if p.cfg.ClientsFile == "" {
		return errors.New("включён режим общего ключа, нет clients_file")
	}
	reg, e := clients.Open(p.cfg.ClientsFile)
	if e != nil {
		return e
	}
	if n == 3 {
		name, e := p.ask("Имя клиента ›")
		if e != nil {
			return e
		}
		if name == "" || clean(name) != name || len([]rune(name)) > 80 {
			return errors.New("укажите имя до 80 символов")
		}
		if e = p.backup("auto"); e != nil {
			return e
		}
		c, e := reg.Add(clients.Client{Name: name})
		if e != nil {
			return e
		}
		p.reload()
		p.print("Создан клиент %s · %s", name, c.ID)
		if e = p.confirm("Показать секретную ссылку в этом терминале?"); e != nil {
			return e
		}
		return p.issue(c, 4)
	}
	if n == 2 && !p.online {
		return errors.New("нет данных о текущих сессиях")
	}
	list := reg.Snapshot()
	usage := map[string]clients.Usage{}
	if p.online {
		for _, u := range p.status.Usage {
			usage[u.ID] = u
		}
	} else {
		a, e := clients.NewAccountant(p.cfg.UsagePath(), reg)
		if e != nil {
			return e
		}
		for _, u := range a.All() {
			usage[u.ID] = u
		}
	}
	if len(list) == 0 {
		p.print("Реестр пуст")
		return nil
	}
	p.print("  №   Имя                 Доступ    Сессии   За период / квота   Срок (UTC)")
	for i, c := range list {
		live := p.status.Active[c.ID]
		if n == 2 && live == 0 {
			continue
		}
		count := "—"
		if p.online {
			count = fmt.Sprint(live)
		}
		expires := "без срока"
		if c.Expires != nil {
			expires = c.Expires.UTC().Format(time.DateOnly)
		}
		u := usage[c.ID]
		p.print("%3d   %-19s %-9s %-8s %-19s %s", i+1, trim(clean(c.Name), 19), accessWord(c), count, size(u.Bytes)+" / "+limitSize(c.Quota), expires)
		if n == 1 {
			p.print("      %s · всего %s · %s · лимит сессий %s", c.ID, size(u.Total), rateWord(c), limitWord(c.MaxSessions))
		}
	}
	if n <= 2 {
		return nil
	}
	i, e := p.number("Клиент, 0 — назад", 0, len(list))
	if e != nil || i == 0 {
		return e
	}
	c := list[i-1]
	p.print("Выбран %s · %s", clean(c.Name), c.ID)
	if n >= 4 && n <= 6 {
		if e = p.confirm("В терминале появится ключ доступа. Продолжить?"); e != nil {
			return e
		}
		return p.issue(c, n)
	}
	if n == 13 || n == 11 {
		action, msg := "disconnect", "Отключить все сессии этого клиента? Клиент может подключиться снова."
		if n == 11 {
			action, msg = "reset", "Сбросить расход за текущий период?"
		}
		if e = p.confirm(msg); e != nil {
			return e
		}
		if n == 11 {
			if e = p.backup("auto"); e != nil {
				return e
			}
		}
		st, e := control(panelSocket, action, c.ID)
		if e == nil && n == 13 {
			p.print("Закрыто сессий: %d", st.Closed)
		}
		return e
	}
	next := c
	switch n {
	case 7:
		name, e := p.ask("Новое имя ›")
		if e != nil {
			return e
		}
		if name == "" || clean(name) != name || len([]rune(name)) > 80 {
			return errors.New("недопустимое имя")
		}
		next.Name = name
	case 8, 16:
		label := "Квота (например 200GB, 0 — снять)"
		if n == 16 {
			label = "Скорость в байтах/с (например 5MB, 0 — снять). Действует с нового подключения"
		}
		s, e := p.ask(label)
		if e != nil {
			return e
		}
		if s == "" {
			return cancelled
		}
		value, e := parseSize(s)
		if e != nil {
			return e
		}
		if n == 16 {
			next.MaxBytesPerSecond = int(value)
			break
		}
		next.Quota = value
		next.Period = ""
		if value > 0 {
			k, e := p.choose("Период", "Месяц", "Сутки", "Без сброса")
			if e != nil || k == 0 {
				return e
			}
			next.Period = []string{"", "month", "day", ""}[k]
		}
	case 9:
		s, e := p.ask("Закрыть доступ с даты ГГГГ-ММ-ДД (00:00 UTC), 0 — без срока")
		if e != nil {
			return e
		}
		next.Expires = nil
		if s != "0" {
			t, e := time.Parse(time.DateOnly, s)
			if e != nil {
				return e
			}
			next.Expires = &t
		}
	case 10:
		next.MaxSessions, e = p.number("Сессий одновременно, 0 — без лимита", 0, 100000)
		if e != nil {
			return e
		}
	case 12:
		next.Disabled = !c.Disabled
		msg := "Заблокировать клиента?"
		if !next.Disabled {
			msg = "Разблокировать клиента?"
		}
		if e = p.confirm(msg); e != nil {
			return e
		}
	case 14:
		if e = p.confirm("Прежний ключ перестанет работать. Перевыпустить?"); e != nil {
			return e
		}
		next.Key, e = clients.NewKey()
		if e != nil {
			return e
		}
	case 15:
		if e = p.confirm("Удалить этого клиента и закрыть все его сессии?"); e != nil {
			return e
		}
	default:
		return errors.New("неизвестное действие")
	}
	if e = p.backup("auto"); e != nil {
		return e
	}
	current, e := clients.Open(p.cfg.ClientsFile)
	if e != nil {
		return e
	}
	old, ok := current.Lookup(c.ID)
	if !ok || !sameClient(c, old) {
		return errors.New("запись уже изменилась, повторите выбор")
	}
	if n == 15 {
		e = current.Remove(c.ID)
	} else {
		_, e = current.Update(c.ID, func(x *clients.Client) error { *x = next; return nil })
	}
	if e != nil {
		return e
	}
	p.reload()
	p.print("Реестр сохранён.")
	if n == 14 || n == 15 {
		p.print("Старые экспортированные файлы и ссылки этого клиента больше не действуют.")
		if data, err := os.ReadFile("/etc/masquevpn/client-first.link"); err == nil {
			if profile, _, err := config.DecodeLink(string(data)); err == nil && profile.ClientID == c.ID {
				for _, suffix := range []string{"link", "json"} {
					path := "/etc/masquevpn/client-first." + suffix
					if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
						p.print("Не удалось убрать старый файл %s", path)
					}
				}
			}
		}
	}
	if n == 14 {
		p.print("Получите новый доступ через пункт 4 меню клиентов.")
	}
	return nil
}
func sameClient(a, b clients.Client) bool {
	if a.Expires != nil && b.Expires != nil && a.Expires.Equal(*b.Expires) {
		a.Expires = b.Expires
	}
	return a == b
}
func limitSize(n int64) string {
	if n <= 0 {
		return "∞"
	}
	return size(n)
}
func (p *panel) reload() {
	if p.online {
		if _, e := control(panelSocket, "reload", ""); e != nil {
			p.print("Не удалось сразу перечитать реестр. Дождитесь планового обновления.")
		}
	}
}

func (p *panel) issue(c clients.Client, n int) error {
	domain := p.host
	if domain == "" || strings.Contains(domain, "*") {
		var e error
		domain, e = p.ask("Домен сервера ›")
		if e != nil {
			return e
		}
	}
	if !validHost(domain) {
		return errors.New("проверьте домен сервера")
	}
	ports, e := p.cfg.UDPPorts()
	if e != nil {
		return e
	}
	cfg := clientConfig(c, config.JoinServer(domain, ports))
	cfg.DNS = prefs().DNS
	if _, e = cfg.DNSServers(); e != nil {
		return e
	}
	link, e := config.EncodeLink(cfg, c.Name)
	if e != nil {
		return e
	}
	switch n {
	case 4:
		p.print("%s", link)
	case 5:
		code, e := qrcode.New(link, qrcode.Medium)
		if e != nil {
			return e
		}
		p.print("%s", code.ToSmallString(false))
	case 6:
		obj := minimalClientJSON(cfg)
		if len(cfg.DNS) > 0 {
			obj["dns"] = cfg.DNS
		}
		b, e := json.MarshalIndent(obj, "", "  ")
		if e != nil {
			return e
		}
		p.print("%s", b)
	}
	return nil
}
func (p *panel) editDNS() error {
	s, e := p.ask("DNS для новых ссылок и JSON через запятую, 0 — по умолчанию ›")
	if e != nil {
		return e
	}
	var x panelPrefs
	if s != "0" {
		for _, part := range strings.Split(s, ",") {
			ip, e := netip.ParseAddr(strings.TrimSpace(part))
			if e != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
				return errors.New("проверьте IP-адрес DNS")
			}
			x.DNS = append(x.DNS, ip.String())
		}
	}
	b, e := json.Marshal(x)
	if e != nil {
		return e
	}
	if e = p.backup("auto"); e != nil {
		return e
	}
	return atomicFile(prefsFile, b, 0600)
}
