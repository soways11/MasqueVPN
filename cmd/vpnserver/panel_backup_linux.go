package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/soways11/masquevpn/internal/clients"
	"github.com/soways11/masquevpn/internal/config"
)

type panelBackup struct {
	Kind    string
	Created time.Time
	Files   map[string][]byte
}

const backupType = "masquevpn-vps-1"
const clientRegistry = "/etc/masquevpn/clients.json"

var standardFiles = []string{serverFile, relayFile, clientRegistry, clientRegistry + ".usage", prefsFile, config.DefaultSiteSeedFile(), "/etc/masquevpn/client-first.link", "/etc/masquevpn/client-first.json"}

func readOptional(path string) ([]byte, error) {
	b, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return nil, nil
	}
	return b, e
}
func (p *panel) backup(kind string) error {
	if _, e := control(panelSocket, "save", ""); e != nil && p.online {
		return e
	}
	b := panelBackup{Kind: backupType, Created: time.Now().UTC(), Files: map[string][]byte{}}
	paths := slices.Clone(standardFiles)
	if p.cfg != nil && p.cfg.ClientsFile != "" && p.cfg.ClientsFile != clientRegistry {
		paths = append(paths, p.cfg.ClientsFile, p.cfg.UsagePath())
	}
	if kind != "auto" {
		e := filepath.WalkDir(config.DefaultACMECache, func(path string, d fs.DirEntry, e error) error {
			if os.IsNotExist(e) {
				return nil
			}
			if e != nil {
				return e
			}
			if d.Type().IsRegular() {
				paths = append(paths, path)
			}
			return nil
		})
		if e != nil {
			return e
		}
	}
	for _, path := range paths {
		raw, e := readOptional(path)
		if e != nil {
			return e
		}
		if raw != nil {
			b.Files[path] = raw
		}
	}
	if b.Files[serverFile] == nil {
		return fmt.Errorf("нет server.json для копирования: %w", os.ErrNotExist)
	}
	data, e := json.Marshal(b)
	if e != nil {
		return e
	}
	path := filepath.Join(backupDir, kind+"-"+b.Created.Format("20060102-150405.000000000")+".json")
	if e = atomicFile(path, data, 0600); e != nil {
		return e
	}
	p.print("Резервная копия (содержит ключи) %s", path)
	if kind == "daily" || kind == "auto" {
		entries, _ := filepath.Glob(filepath.Join(backupDir, kind+"-*.json"))
		for len(entries) > 15 {
			if e = os.Remove(entries[0]); e != nil {
				return e
			}
			entries = entries[1:]
		}
	}
	return nil
}
func (p *panel) backupsMenu() error {
	n, e := p.choose("Резервные копии", "Полная копия и экспорт", "Список", "Восстановить из списка", "Импортировать файл копии", "Ежедневные копии · включить", "Ежедневные копии · отключить", "Показать расписание")
	if e != nil || n == 0 {
		return e
	}
	switch n {
	case 1:
		return p.backup("manual")
	case 5, 6:
		a := "enable"
		if n == 6 {
			a = "disable"
		}
		return p.show("systemctl", a, "--now", "masquevpn-backup.timer")
	case 7:
		return p.show("systemctl", "list-timers", "--all", "masquevpn-backup.timer")
	}
	var path string
	if n == 4 {
		path, e = p.ask("Абсолютный путь к доверенной резервной копии ›")
		if e != nil {
			return e
		}
		if !filepath.IsAbs(path) {
			return errors.New("нужен абсолютный путь")
		}
	} else {
		list, e := filepath.Glob(filepath.Join(backupDir, "*.json"))
		if e != nil {
			return e
		}
		if len(list) == 0 {
			p.print("Копий пока нет")
			return nil
		}
		slices.Reverse(list)
		for i, f := range list {
			p.print("%3d  %s", i+1, filepath.Base(f))
		}
		if n == 2 {
			return nil
		}
		k, e := p.number("Копия, 0 — назад", 0, len(list))
		if e != nil || k == 0 {
			return e
		}
		path = list[k-1]
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 64<<20))
	if e != nil {
		return e
	}
	var b panelBackup
	if e = json.Unmarshal(raw, &b); e != nil {
		return e
	}
	files, e := b.restoreFiles()
	if e != nil {
		return e
	}
	if e = p.confirm("Вернуть конфигурацию и ключи от " + b.Created.Format(time.DateTime) + " UTC? Сессии будут прерваны."); e != nil {
		return e
	}
	return p.apply(files, true)
}
func (b panelBackup) restoreFiles() (map[string][]byte, error) {
	if b.Kind != backupType || len(b.Files[serverFile]) == 0 || len(b.Files[clientRegistry]) == 0 {
		return nil, errors.New("нужна копия панели со стандартным реестром")
	}
	var c config.Server
	if e := json.Unmarshal(b.Files[serverFile], &c); e != nil {
		return nil, e
	}
	c.Defaults()
	if c.ClientsFile != clientRegistry || c.UsagePath() != clientRegistry+".usage" || c.ACME.Enabled() && c.ACME.CacheDir != config.DefaultACMECache {
		return nil, errors.New("нестандартные пути требуют ручного переноса")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if raw := b.Files[relayFile]; raw != nil {
		if _, err := parseQUICEgress(bytes.NewReader(raw), serverHost(&c)); err != nil {
			return nil, errors.New("ошибка профиля выхода")
		}
	}
	for path, data := range b.Files {
		if slices.Contains(standardFiles, path) {
			continue
		}
		if filepath.Dir(path) != config.DefaultACMECache || filepath.Clean(path) != path || data == nil {
			return nil, errors.New("посторонний путь в копии")
		}
	}
	// Проверяем импорт реестра и счётчиков до остановки службы.
	dir, e := os.MkdirTemp("", "masquevpn-check-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "clients.json")
	if e = os.WriteFile(path, b.Files[clientRegistry], 0600); e != nil {
		return nil, e
	}
	reg, e := clients.Open(path)
	if e != nil {
		return nil, e
	}
	if usage := b.Files[clientRegistry+".usage"]; usage != nil {
		if e = os.WriteFile(path+".usage", usage, 0600); e != nil {
			return nil, e
		}
		if _, e = clients.NewAccountant(path+".usage", reg); e != nil {
			return nil, e
		}
	}
	for _, key := range standardFiles {
		if _, ok := b.Files[key]; !ok && key != config.DefaultSiteSeedFile() {
			b.Files[key] = nil
		}
	}
	return b.Files, nil
}

func serviceWithRelay(raw []byte, relay bool) ([]byte, error) {
	const cmd = "ExecStart=" + serverBin + " -config " + serverFile
	const via = cmd + " -upstream-quic " + relayFile
	lines := strings.Split(string(raw), "\n")
	found := false
	for i, line := range lines {
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		if found || line != cmd && line != via {
			return nil, errors.New("нестандартный ExecStart. Проверьте службу вручную")
		}
		found = true
		lines[i] = cmd
		if relay {
			lines[i] = via
		}
	}
	if !found {
		return nil, errors.New("нет ExecStart в службе")
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func writeChanges(files map[string][]byte) error {
	// Маршрут включается только вместе с профилем. Службу меняем последней.
	paths := make([]string, 0, len(files))
	for path := range files {
		if path != serviceFile {
			paths = append(paths, path)
		}
	}
	if _, ok := files[serviceFile]; ok {
		paths = append(paths, serviceFile)
	}
	for _, path := range paths {
		data := files[path]
		if data == nil {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		mode := os.FileMode(0600)
		if path == serviceFile {
			mode = 0644
		}
		if path == serverBin || strings.HasPrefix(path, toolsDir+"/") {
			mode = 0755
		}
		if e := atomicFile(path, data, mode); e != nil {
			return e
		}
	}
	if _, ok := files[serviceFile]; ok {
		_, e := command("systemctl", "daemon-reload")
		return e
	}
	return nil
}

// Сначала сохраняем исходные файлы. При отказе проверки или старта
// восстанавливаем тот же комплект, включая unit и локальный профиль выхода.
func (p *panel) apply(files map[string][]byte, restore bool) error {
	if relay, ok := files[relayFile]; ok {
		unit, e := os.ReadFile(serviceFile)
		if e != nil {
			return e
		}
		next, e := serviceWithRelay(unit, relay != nil)
		if e != nil {
			return e
		}
		if !bytes.Equal(next, unit) {
			files[serviceFile] = next
		}
	}
	active := p.online
	if !active {
		state, e := command("systemctl", "is-active", "masquevpn")
		active = e == nil || state == "activating"
	}
	if !restore {
		if e := p.confirm("Применить изменения? Работающая служба будет перезапущена."); e != nil {
			return e
		}
	}
	// Не прерываем замену комплекта файлов по Ctrl+C или при обрыве SSH.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(signals)
	if restore && active {
		if _, e := command("systemctl", "stop", "masquevpn"); e != nil {
			return e
		}
		p.online = false
	}
	restartOld := func() error {
		if restore && active {
			_, e := command("systemctl", "start", "masquevpn")
			return e
		}
		return nil
	}
	kind := "auto"
	if restore {
		kind = "manual"
	}
	if e := p.backup(kind); e != nil && !(restore && errors.Is(e, os.ErrNotExist)) {
		return errors.Join(e, restartOld())
	}
	old := map[string][]byte{}
	for path := range files {
		data, e := readOptional(path)
		if e != nil {
			return errors.Join(e, restartOld())
		}
		old[path] = data
	}
	rollback := func(cause error) error {
		if restore && active {
			_, _ = command("systemctl", "stop", "masquevpn")
		}
		e := writeChanges(old)
		if e == nil && active {
			_, e = command("systemctl", "restart", "masquevpn")
			if e == nil {
				e = waitReady(false, false)
			}
		}
		if e != nil {
			return fmt.Errorf("%v. Не удалось завершить откат: %w", cause, e)
		}
		return fmt.Errorf("возвращены прежние файлы: %w", cause)
	}
	if e := writeChanges(files); e != nil {
		return rollback(e)
	}
	if e := checkInstalled(); e != nil {
		return rollback(e)
	}
	c, e := config.LoadServer(serverFile)
	if e != nil {
		return rollback(e)
	}
	if c.Pool6 == "" || c.TUN.MTU < 1280 {
		return rollback(errors.New("требуется IPv6 и MTU от 1280"))
	}
	if active {
		if _, e = command("systemctl", "restart", "masquevpn"); e != nil {
			return rollback(e)
		}
		certChanged := !p.status.CertificateUntil.IsZero() || c.ACME.Enabled() && (p.cfg == nil || !p.cfg.ACME.Enabled() || serverHost(c) != p.host || c.ACME.DirectoryURL != p.cfg.ACME.DirectoryURL)
		if e = waitReady(files[relayFile] != nil, certChanged); e != nil {
			return rollback(e)
		}
	}
	p.print("Изменения применены.")
	return nil
}
