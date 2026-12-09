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
	}
	inet := start(t, nsInet, "inetsrv", filepath.Join(bin, "inetsrv"), "-addr", origin+":8080", "-udp", origin+":7", "-dns", origin+":53", "-dns-a", name+"="+origin)

	dir := t.TempDir()
	ca, cert, key := certs(t, dir)
	server := filepath.Join(bin, "vpnserver")
	entryKey := strings.TrimSpace(sh(t, server, "genkey"))
	exitKey := strings.TrimSpace(sh(t, server, "genkey"))
	serverConfig := func(addr, authKey string) map[string]any {
		cfg := map[string]any{"listen": addr, "auth_key": authKey, "cert_file": cert, "key_file": key,
			"tcp": map[string]bool{"disabled": true}, "pool4": "10.66.0.0/24", "log_level": "debug"}
		if ipv6 {
			cfg["pool6"] = "fd66::/64"
		}
		return cfg
	}
	exitConfig := writeJSON(t, filepath.Join(dir, "exit.json"), serverConfig("172.20.1.2:443", exitKey))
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
		mustNS(t, nsCli, "ping", "-6", "-c", "2", "-W", "2", origin6)
	}
	if got := mustNS(t, nsCli, "bash", "-c", "exec 3<>/dev/udp/"+origin+"/7; printf relay-udp >&3; timeout 3 head -c 9 <&3"); got != "relay-udp" {
		t.Fatalf("UDP echo: %q", got)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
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

	exit.stop(t)
	if _, err := nsRun(nsCli, "curl", "--noproxy", "*", "-fsS", "--max-time", "3", url); err == nil {
		t.Fatal("VPN fell back to the entry server's direct route")
	}
	if out, err := dnsRequest(); err == nil {
		t.Fatalf("DNS fell back to the entry server's direct route: %s", out)
	}
	mustNS(t, nsSrv, "curl", "--noproxy", "*", "-fsS", "--max-time", "5", url)
	startExit()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := nsRun(nsCli, "curl", "--noproxy", "*", "-fsS", "--max-time", "2", url); err == nil && strings.TrimSpace(out) == exitIP {
			if out, err := dnsRequest(); err != nil {
				t.Fatalf("DNS did not recover through the exit server: %v\n%s", err, out)
			}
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
