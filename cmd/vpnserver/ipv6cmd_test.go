package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/soways11/masquevpn/internal/config"
)

func TestEnableIPv6(t *testing.T) {
	for _, tc := range []struct {
		name, pools, want4, want6 string
	}{
		{"implicit", "", "10.66.0.0/24", defaultPool6},
		{"custom", `"pool4":"10.90.1.0/24",`, "10.90.1.0/24", defaultPool6},
		{"existing", `"pool4":"10.71.0.0/24","pool6":"fd66:0:0:66::/64",`, "10.71.0.0/24", "fd66:0:0:66::/64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := testServerConfig(t)
			before := []byte(strings.Replace(installLike, `"pool4": "10.66.0.0/24",`, tc.pools, 1))
			if err := os.WriteFile(path, before, 0600); err != nil {
				t.Fatal(err)
			}
			if err := configureIPv6(path, false, true, io.Discard); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, before) {
				t.Fatal("проверка изменила конфигурацию")
			}
			for range 2 {
				if err := configureIPv6(path, false, false, io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := config.LoadServer(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Pool4 != tc.want4 || cfg.Pool6 != tc.want6 || cfg.Listen != ":8443" ||
				cfg.TCPAddr() != ":443" || cfg.ClientsFile != "/etc/masquevpn/clients.json" {
				t.Fatal("изменились настройки сервера")
			}
			backups, _ := filepath.Glob(path + ".bak.*")
			if tc.name == "existing" {
				b, err := os.ReadFile(path)
				if err != nil || len(backups) != 0 || !bytes.Equal(b, before) {
					t.Fatal("уже настроенный пул изменён")
				}
				return
			}
			if len(backups) != 1 {
				t.Fatalf("число резервных копий: %d", len(backups))
			}
			if b, err := os.ReadFile(backups[0]); err != nil || !bytes.Equal(b, before) {
				t.Fatal("неверная резервная копия")
			}
			for _, name := range []string{path, backups[0]} {
				if fi, err := os.Stat(name); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0600) {
					t.Fatalf("права файла %s", name)
				}
			}
		})
	}
}

func TestIPv6RejectsIncompatibleConfig(t *testing.T) {
	for _, bad := range []string{
		strings.Replace(installLike, "1280", "1200", 1),
		strings.Replace(installLike, "{", `{"nat":{"no_ipv6":true},`, 1),
		strings.Replace(installLike, "{", `{"nat":{"disabled":true},`, 1),
		"{",
	} {
		path := testServerConfig(t)
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := configureIPv6(path, false, false, io.Discard); err == nil {
			t.Fatal("принята несовместимая конфигурация")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != bad {
			t.Fatal("конфигурация изменилась после ошибки")
		}
	}
}
