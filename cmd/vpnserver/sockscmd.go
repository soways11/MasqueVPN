package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"

	"github.com/soways11/masquevpn/internal/config"
	"github.com/soways11/masquevpn/internal/socksegress"
)

type socksOptions struct {
	server   *socksegress.ServerConfig
	upstream *socksegress.Profile
}

func loadSocks(dir string) (socksOptions, error) {
	if dir == "" {
		return socksOptions{}, nil
	}
	server, err := socksegress.LoadServer(filepath.Join(dir, socksegress.ServerFile))
	if err != nil {
		return socksOptions{}, err
	}
	opt := socksOptions{server: &server}
	p, err := socksegress.LoadProfile(filepath.Join(dir, socksegress.UpstreamFile))
	if errors.Is(err, os.ErrNotExist) {
		return opt, nil
	}
	if err != nil {
		return socksOptions{}, err
	}
	if sameSocksServer(server.Profile, p) {
		return socksOptions{}, errors.New("нельзя указать этот сервер как собственный выход SOCKS5")
	}
	opt.upstream = &p
	return opt, nil
}

func sameSocksServer(a, b socksegress.Profile) bool {
	ac, _ := pem.Decode([]byte(a.Certificate))
	bc, _ := pem.Decode([]byte(b.Certificate))
	return ac != nil && bc != nil && bytes.Equal(ac.Bytes, bc.Bytes)
}

func socksCommand(args []string, in io.Reader, out, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "использование: vpnserver socks init|port|import")
		return 2
	}
	flags := flag.NewFlagSet("socks "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "/etc/masquevpn/socks", "каталог SOCKS5")
	listen := flags.String("listen", ":1080", "адрес прослушивания (init)")
	address := flags.String("address", "", "адрес для выдаваемого конфига (init)")
	file := flags.String("file", "-", "конфиг выхода, '-' читает stdin (import)")
	vpnConfig := flags.String("vpn-config", "", "проверить совместимость с конфигурацией VPN (import)")
	check := flags.Bool("check", false, "только проверить файл (import)")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return 2
	}
	var err error
	switch args[0] {
	case "init":
		err = socksegress.Init(*dir, *listen, *address)
	case "port":
		var s socksegress.ServerConfig
		s, err = socksegress.LoadServer(filepath.Join(*dir, socksegress.ServerFile))
		if err == nil {
			_, port, _ := net.SplitHostPort(s.Listen)
			_, err = fmt.Fprintln(out, port)
		}
	case "import":
		if *vpnConfig != "" {
			cfg, loadErr := config.LoadServer(*vpnConfig)
			if loadErr != nil {
				err = loadErr
			} else if len(cfg.TunnelAllow) != 0 {
				err = errors.New("tunnel_allow несовместим с выходом через SOCKS5")
			}
		}
		if err == nil {
			err = importUpstream(*dir, *file, *check, in)
		}
	default:
		fmt.Fprintln(stderr, "использование: vpnserver socks init|port|import")
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "SOCKS5:", err)
		return 1
	}
	return 0
}

func importUpstream(dir, path string, check bool, in io.Reader) error {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	p, err := socksegress.ReadProfile(in)
	if err != nil {
		return err
	}
	s, err := socksegress.LoadServer(filepath.Join(dir, socksegress.ServerFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && sameSocksServer(s.Profile, p) {
		return errors.New("нельзя указать этот сервер как собственный выход SOCKS5")
	}
	if check {
		return nil
	}
	return socksegress.WriteProfile(filepath.Join(dir, socksegress.UpstreamFile), p)
}
