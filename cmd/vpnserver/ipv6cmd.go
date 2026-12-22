package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/soways11/masquevpn/internal/config"
)

const defaultPool6 = "fd66:6f76:706e::/64"

// ipv6Command позволяет подготовить уже установленный сервер без перевыпуска
// ключей и повторной установки. Проверка маршрута не отправляет пакетов.
func ipv6Command(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ipv6", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultServerConfig(), "конфигурация сервера")
	enable := fs.Bool("enable", false, "добавить IPv6 к текущим пулам")
	check := fs.Bool("check", false, "только проверить возможность включения IPv6")
	relay := fs.Bool("relay", false, "выход через второй сервер, локальный IPv6-маршрут не требуется")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *check == *enable || (*enable && *path == "") {
		fmt.Fprintln(stderr, "vpnserver ipv6 [-config ФАЙЛ] [-relay] -check | -enable")
		return 2
	}
	if err := checkIPv6Network(*relay); err != nil {
		fmt.Fprintln(stderr, "vpnserver ipv6:", err)
		return 1
	}
	// Установщик передаёт пустой путь при проверке до первой установки.
	if *path != "" {
		if err := configureIPv6(*path, *relay, *check, stdout); err != nil {
			fmt.Fprintln(stderr, "vpnserver ipv6:", err)
			return 1
		}
	}
	return 0
}

func checkIPv6Network(relay bool) error {
	if v, err := os.ReadFile("/proc/sys/net/ipv6/conf/default/disable_ipv6"); err == nil && strings.TrimSpace(string(v)) == "1" {
		return errors.New("IPv6 отключён для новых интерфейсов (net.ipv6.conf.default.disable_ipv6=1)")
	}
	if relay {
		// Внутренние IPv6-пакеты могут передаваться и по QUIC поверх IPv4.
		c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			return fmt.Errorf("IPv6 недоступен на входном сервере: %w", err)
		}
		return c.Close()
	}
	c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2606:4700::1111"), Port: 443})
	if err != nil {
		return fmt.Errorf("нет маршрута IPv6 на выходном сервере: %w", err)
	}
	return c.Close()
}

func configureIPv6(path string, relay, check bool, stdout io.Writer) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := config.LoadServer(path)
	if err != nil {
		return err
	}
	if cfg.TUN.MTU < 1280 {
		return errors.New("для IPv6 требуется tun.mtu не меньше 1280")
	}
	if cfg.Pool6 != "" {
		fmt.Fprintln(stdout, "IPv6 уже настроен, сохраняю пул", cfg.Pool6)
		return nil
	}
	if !relay && (cfg.NAT.Disabled || cfg.NAT.NoIPv6) {
		return errors.New("NAT66 отключён: задайте маршрутизируемый pool6 вручную или разрешите NAT66")
	}
	if check {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	// Defaults подставляет IPv4 только при отсутствии обоих пулов.
	// Зафиксируем действующее значение, чтобы при добавлении pool6 не потерять IPv4.
	fields["pool4"], _ = json.Marshal(cfg.Pool4)
	fields["pool6"], _ = json.Marshal(defaultPool6)
	out, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return err
	}
	backup, err := replaceServerConfig(path, raw, append(out, '\n'))
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "добавлен пул IPv6", defaultPool6, "— требуется перезапуск сервера")
	fmt.Fprintln(stdout, "прежняя конфигурация:", backup)
	return nil
}
