//go:build e2e && linux

package e2e

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQUICRelayForwardsVPNPackets(t *testing.T) {
	requireEnv(t)
	bin := buildBinaries(t)
	topology(t)
	const (
		nsExit  = "gv-exit"
		origin  = "11.0.0.53" // reachable only inside the isolated test network
		origin6 = "2a0a:abcd::53"
		name    = "quic-origin.example.test"
		exitIP  = "172.20.2.1"
		url     = "http://" + origin + ":8080/whoami"
		url6    = "http://[" + origin6 + "]:8080/whoami"
	)
	sh(t, "ip", "netns", "add", nsExit)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", nsExit).Run() })
	mustNS(t, nsExit, "ip", "link", "set", "lo", "up")
	link := func(ns1, nic1, addr1, ns2, nic2, addr2 string) {
		sh(t, "ip", "link", "add", nic1, "netns", ns1, "type", "veth", "peer", "name", nic2, "netns", ns2)
		mustNS(t, ns1, "ip", "addr", "add", addr1, "dev", nic1)
		mustNS(t, ns2, "ip", "addr", "add", addr2, "dev", nic2)
		mustNS(t, ns1, "ip", "link", "set", nic1, "up")
		mustNS(t, ns2, "ip", "link", "set", nic2, "up")
	}
	link(nsSrv, "hop0", "172.20.1.1/24", nsExit, "entry0", "172.20.1.2/24")
	link(nsExit, "exit0", exitIP+"/24", nsInet, "inet1", "172.20.2.2/24")
	mustNS(t, nsExit, "ip", "route", "add", "default", "via", "172.20.2.2")
	mustNS(t, nsInet, "ip", "addr", "add", origin+"/32", "dev", "lo")
	ipv6State, _ := nsRun(nsExit, "ip", "-6", "addr", "show", "dev", "lo")
	ipv6 := strings.Contains(ipv6State, "::1/")
	if ipv6 {
		mustNS(t, nsExit, "ip", "-6", "addr", "add", "fd20:2::1/64", "dev", "exit0", "nodad")
		mustNS(t, nsInet, "ip", "-6", "addr", "add", "fd20:2::2/64", "dev", "inet1", "nodad")
		mustNS(t, nsInet, "ip", "-6", "addr", "add", origin6+"/128", "dev", "lo", "nodad")
		mustNS(t, nsExit, "ip", "-6", "route", "add", "default", "via", "fd20:2::2", "dev", "exit0")
		start(t, nsInet, "inetsrv6", filepath.Join(bin, "inetsrv"), "-addr", "["+origin6+"]:8080", "-udp", "["+origin6+"]:7")
	}
	inet := start(t, nsInet, "inetsrv", filepath.Join(bin, "inetsrv"), "-addr", origin+":8080", "-udp", origin+":7", "-dns", origin+":53", "-dns-a", name+"="+origin)

	dir := t.TempDir()
	ca, cert, key := certs(t, dir)
	server := filepath.Join(bin, "vpnserver")
	entryKey := strings.TrimSpace(sh(t, server, "genkey"))
	exitKey := strings.TrimSpace(sh(t, server, "genkey"))
	serverConfig := func(addr, authKey string) map[string]any {
		return map[string]any{"listen": addr, "auth_key": authKey, "cert_file": cert, "key_file": key,
			"tcp": map[string]bool{"disabled": true}, "pool4": "10.66.0.0/24", "log_level": "debug"}
	}
	exitConfig := writeJSON(t, filepath.Join(dir, "exit.json"), serverConfig("172.20.1.2:443", exitKey))
	if ipv6 {
		mustNS(t, nsExit, server, "ipv6", "-config", exitConfig, "-enable")
	}
	startExit := func() *proc {
		p := start(t, nsExit, "exit-server", server, "-config", exitConfig)
		p.waitLog(t, "сервер запущен", 10*time.Second)
		return p
	}
	exit := startExit()
	upstream := writeJSON(t, filepath.Join(dir, "upstream.json"), map[string]any{
		"server": "172.20.1.2:443", "server_name": sni, "auth_key": exitKey, "ca_file": ca, "dns": []string{origin},
		"client_id": "test-entry-relay",
	})
	entryConfig := writeJSON(t, filepath.Join(dir, "entry.json"), serverConfig("10.0.0.1:443", entryKey))
	if ipv6 {
		// Только IPv4 между узлами. Входу для передачи IPv6 достаточно TUN.
		if _, err := nsRun(nsSrv, server, "ipv6", "-config", entryConfig, "-check"); err == nil {
			t.Fatal("проверка прямого выхода приняла сервер без IPv6-маршрута")
		}
		mustNS(t, nsSrv, server, "ipv6", "-config", entryConfig, "-enable", "-relay")
	}
	entry := start(t, nsSrv, "entry-server", server, "-config", entryConfig, "-upstream-quic", upstream)
	entry.waitLog(t, "QUIC-выход подключён", 15*time.Second)
	entry.waitLog(t, "сервер запущен", 10*time.Second)
	s := &stand{dir: dir, bin: bin, ca: ca, authKey: entryKey}
	s.startClient(t, opts{transport: "quic"})

	if got := strings.TrimSpace(curl(t, url)); got != exitIP {
		t.Fatalf("VPN exited from %q, want %s", got, exitIP)
	}
	if got := strings.TrimSpace(mustNS(t, nsSrv, "curl", "--noproxy", "*", "-fsS", "--max-time", "5", url)); got != "203.0.113.1" {
		t.Fatalf("host traffic used %q, want entry server's direct route", got)
	}
	mustNS(t, nsCli, "ping", "-c", "2", "-W", "2", origin)
	if ipv6 {
		if got := strings.TrimSpace(curl(t, url6)); got != "fd20:2::1" {
			t.Fatalf("IPv6 вышел с адреса %q вместо адреса второго сервера", got)
		}
		mustNS(t, nsCli, "ping", "-6", "-c", "2", "-s", "1232", "-W", "2", origin6)
		if got := mustNS(t, nsCli, "bash", "-c", "exec 3<>/dev/udp/"+origin6+"/7; printf relay-udp6 >&3; timeout 3 head -c 10 <&3"); got != "relay-udp6" {
			t.Fatalf("IPv6 UDP echo: %q", got)
		}
		t.Log("IPv6 через два сервера: TCP, UDP и ICMPv6 (1280 байт)")
		// Добавляем работающий обходной путь на входе перед проверкой отказа.
		mustNS(t, nsSrv, "ip", "-6", "addr", "add", "fd20:1::1/64", "dev", "srv1", "nodad")
		mustNS(t, nsInet, "ip", "-6", "addr", "add", "fd20:1::2/64", "dev", "inet0", "nodad")
		mustNS(t, nsSrv, "ip", "-6", "route", "add", origin6+"/128", "via", "fd20:1::2")
		mustNS(t, nsInet, "ip", "-6", "route", "add", "fd66:6f76:706e::/64", "via", "fd20:1::1")
	}
	if got := mustNS(t, nsCli, "bash", "-c", "exec 3<>/dev/udp/"+origin+"/7; printf relay-udp >&3; timeout 3 head -c 9 <&3"); got != "relay-udp" {
		t.Fatalf("UDP echo: %q", got)
	}

	// Имитируем потерю маршрутов и policy rules без остановки туннеля и без перезапуска VPN.
	families := []string{"-4"}
	if ipv6 {
		families = append(families, "-6")
	}
	for _, family := range families {
		mustNS(t, nsSrv, "ip", family, "route", "flush", "table", "7444")
		for range 2 {
			mustNS(t, nsSrv, "ip", family, "rule", "del", "priority", "7438", "table", "7444")
		}
	}
	entry.waitLog(t, "восстановлены правила QUIC-выхода", 12*time.Second)
	checkRules := func() {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for _, family := range families {
			got := mustNS(t, nsSrv, "ip", family, "rule", "show")
			for strings.Count(got, "lookup 7444") < 2 && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
				got = mustNS(t, nsSrv, "ip", family, "rule", "show")
			}
			if strings.Count(got, "lookup 7444") != 2 || !strings.Contains(got, "fwmark 0x7444") || !strings.Contains(got, "iif ") {
				t.Fatalf("неверные правила %s после восстановления: %s", family, got)
			}
		}
	}
	checkRules()
	if strings.TrimSpace(curl(t, url)) != exitIP || (ipv6 && strings.TrimSpace(curl(t, url6)) != "fd20:2::1") {
		t.Fatal("после восстановления трафик не вышел через второй сервер")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Экспериментальный протокол RFC 3692 без портов и заголовков TCP/UDP.
	rawProbe := func(dst, wantSrc string) {
		t.Helper()
		echo := start(t, nsInet, "raw-echo", "env", "RELAY_ECHO="+dst, "RELAY_SRC="+wantSrc, self, "-test.run=^TestRelayRawIP$", "-test.v")
		echo.waitLog(t, "raw ready", 5*time.Second)
		mustNS(t, nsCli, "env", "RELAY_DST="+dst, self, "-test.run=^TestRelayRawIP$")
		t.Log("IP protocol 253 через два сервера", dst)
	}
	rawProbe(origin, exitIP)
	if ipv6 {
		rawProbe(origin6, "fd20:2::1")
	}
	for _, ns := range []string{nsSrv, nsExit} {
		if out := strings.TrimSpace(mustNS(t, ns, "ss", "-Hltn")); out != "" {
			t.Fatalf("unexpected TCP listener in %s:\n%s", ns, out)
		}
	}
	dnsRequest := func() (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", nsCli, self, "-test.run=^TestQUICRelayDNSProbe$")
		cmd.Env = append(os.Environ(), "MASQUEVPN_RELAY_DNS="+origin, "MASQUEVPN_RELAY_DNS_NAME="+name)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := dnsRequest(); err != nil {
		t.Fatalf("VPN DNS request: %v\n%s", err, out)
	}
	inet.waitLog(t, "dns src="+exitIP+" name="+name, 5*time.Second)

	assertNoIPv6Bypass := func() {
		t.Helper()
		if got := strings.TrimSpace(mustNS(t, nsSrv, "curl", "--noproxy", "*", "-fsS", "--max-time", "5", url6)); got != "fd20:1::1" {
			t.Fatalf("нет прямого пути IPv6 для контрольного запроса: %q", got)
		}
		if _, err := nsRun(nsCli, "curl", "--noproxy", "*", "-fsS", "--max-time", "3", url6); err == nil {
			t.Fatal("утечка IPv6 через входной сервер")
		}
	}
	exit.stop(t)
	if ipv6 {
		assertNoIPv6Bypass()
	}
	if _, err := nsRun(nsCli, "curl", "--noproxy", "*", "-fsS", "--max-time", "3", url); err == nil {
		t.Fatal("VPN fell back to the entry server's direct route")
	}
	if out, err := dnsRequest(); err == nil {
		t.Fatalf("DNS fell back to the entry server's direct route: %s", out)
	}
	mustNS(t, nsSrv, "curl", "--noproxy", "*", "-fsS", "--max-time", "5", url)
	if ipv6 {
		// Временное восстановление только IPv4 не должно открывать прямой IPv6.
		v4Config := writeJSON(t, filepath.Join(dir, "exit4.json"), serverConfig("172.20.1.2:443", exitKey))
		v4Exit := start(t, nsExit, "exit4-server", server, "-config", v4Config)
		entry.waitLog(t, "QUIC-выход не выдал IPv6", 25*time.Second)
		if got := strings.TrimSpace(curl(t, "--max-time", "5", url)); got != exitIP {
			t.Fatalf("IPv4 при отсутствии IPv6: %q", got)
		}
		assertNoIPv6Bypass()
		v4Exit.stop(t)
	}
	startExit()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := nsRun(nsCli, "curl", "--noproxy", "*", "-fsS", "--max-time", "2", url); err == nil && strings.TrimSpace(out) == exitIP {
			if ipv6 && strings.TrimSpace(curl(t, "--max-time", "5", url6)) != "fd20:2::1" {
				t.Fatal("IPv6 не восстановился через второй сервер")
			}
			if out, err := dnsRequest(); err != nil {
				t.Fatalf("DNS did not recover through the exit server: %v\n%s", err, out)
			}
			checkRules()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("VPN did not reconnect through the exit server")
}

// Run the DNS client inside the VPN client's network namespace.
func TestQUICRelayDNSProbe(t *testing.T) {
	address := os.Getenv("MASQUEVPN_RELAY_DNS")
	if address == "" {
		t.Skip("helper process")
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(address, "53"))
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	ips, err := resolver.LookupNetIP(ctx, "ip4", os.Getenv("MASQUEVPN_RELAY_DNS_NAME")+".")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr(address) {
		t.Fatalf("DNS answered %v: %v", ips, err)
	}
}

// TestRelayRawIP запускается в пространствах имён клиента и получателя.
func TestRelayRawIP(t *testing.T) {
	host := os.Getenv("RELAY_ECHO")
	echo := host != ""
	if !echo {
		host = os.Getenv("RELAY_DST")
		if host == "" {
			t.Skip("helper process")
		}
	}
	network := "ip4:253"
	if netip.MustParseAddr(host).Is6() {
		network = "ip6:253"
	}
	addr := &net.IPAddr{IP: net.ParseIP(host)}
	var c *net.IPConn
	var err error
	if echo {
		c, err = net.ListenIP(network, addr)
	} else {
		c, err = net.DialIP(network, nil, addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	const payload = "masquevpn-raw-ip"
	if echo {
		t.Log("raw ready")
	} else if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	var buf [128]byte
	n, peer, err := c.ReadFromIP(buf[:])
	if err != nil || string(buf[:n]) != payload {
		t.Fatalf("raw IP from %v: %q, %v", peer, buf[:n], err)
	}
	if echo {
		if peer.String() != os.Getenv("RELAY_SRC") {
			t.Fatalf("пакет пришёл с неожиданного адреса %v", peer)
		}
		if _, err := c.WriteToIP(buf[:n], peer); err != nil {
			t.Fatal(err)
		}
	}
}
