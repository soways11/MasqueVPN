package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/soways11/masquevpn/internal/config"
)

func parseQUICEgress(r io.Reader, localHost string) (*config.Client, error) {
	const maxProfile = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(r, maxProfile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProfile {
		return nil, errors.New("слишком большой VPN-конфиг выхода")
	}
	cfg, _, err := config.ParseShared(string(raw))
	if err != nil {
		return nil, fmt.Errorf("нужен VPN-конфиг или ссылка MasqueVPN: %w", err)
	}
	if strings.EqualFold(strings.TrimSuffix(cfg.Host(), "."), strings.TrimSuffix(localHost, ".")) {
		return nil, errors.New("нельзя указать этот сервер как собственный выход QUIC")
	}
	cfg.Transport = "quic"
	cfg.NoReconnect = false
	return cfg, nil
}

func relayCommand(args []string, in io.Reader, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "import" {
		fmt.Fprintln(stderr, "использование: vpnserver relay import -file ФАЙЛ [-out ФАЙЛ | -check]")
		return 2
	}
	flags := flag.NewFlagSet("relay import", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "-", "VPN-конфиг или ссылка; '-' читает stdin")
	out := flags.String("out", "/etc/masquevpn/relay.json", "куда сохранить конфиг")
	check := flags.Bool("check", false, "только проверить файл")
	localHost := flags.String("local-host", "", "собственный домен")
	vpnConfig := flags.String("vpn-config", "", "проверить совместимость с конфигурацией VPN")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return 2
	}
	if err := importRelay(in, *file, *out, *localHost, *vpnConfig, *check); err != nil {
		fmt.Fprintln(stderr, "QUIC-выход:", err)
		return 1
	}
	return 0
}

func importRelay(in io.Reader, path, out, localHost, vpnConfig string, check bool) error {
	if vpnConfig != "" {
		cfg, err := config.LoadServer(vpnConfig)
		if err != nil {
			return err
		}
		if err := checkRelayServer(cfg); err != nil {
			return err
		}
	}
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	cfg, err := parseQUICEgress(in, localHost)
	if err != nil || check {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(out), ".relay-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(cfg)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), out)
}

func checkRelayServer(cfg *config.Server) error {
	if len(cfg.TunnelAllow) != 0 {
		return errors.New("tunnel_allow несовместим с выходом через второй сервер")
	}
	return nil
}

func loadRelay(path string) (*config.Client, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseQUICEgress(f, "")
}
