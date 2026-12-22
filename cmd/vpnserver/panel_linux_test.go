package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/soways11/masquevpn/internal/clients"
	"github.com/soways11/masquevpn/internal/masque"
)

func TestPanelInput(t *testing.T) {
	var buf bytes.Buffer
	p := panel{in: bufio.NewScanner(strings.NewReader("x\n-1\n3\n2\n\nда\n")), out: &buf}
	if n, e := p.choose("menu", "one", "two"); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	if p.confirm("delete") != cancelled || p.confirm("delete") != nil {
		t.Fatal("confirmation")
	}
	if validContact("user@Example.com") || !validContact("admin+vpn@domain.test") || validHost("vpn.test:443") {
		t.Fatal("validation")
	}
	for _, s := range []string{"NaN", "Inf", "1e42GB", "-1", "0.1"} {
		if _, e := parseSize(s); e == nil {
			t.Fatal(s)
		}
	}
}
func TestPanelSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control", "p.sock")
	reg, e := clients.Open(filepath.Join(dir, "clients"))
	if e != nil {
		t.Fatal(e)
	}
	c, e := reg.Add(clients.Client{Name: "a"})
	if e != nil {
		t.Fatal(e)
	}
	acc, e := clients.NewAccountant(filepath.Join(dir, "usage"), reg)
	if e != nil {
		t.Fatal(e)
	}
	acc.Account(c.ID, 42)
	pool, e := masque.NewIPPool(netip.MustParsePrefix("10.66.0.0/24"))
	if e != nil {
		t.Fatal(e)
	}
	handler, e := masque.NewHandler(masque.ServerConfig{Pool: pool})
	if e != nil {
		t.Fatal(e)
	}
	state := controlState{handler: handler, registry: reg, account: acc}
	stop, e := state.listen(path)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("socket", e)
	}
	if _, e = state.listen(path); e == nil {
		t.Fatal("duplicate socket")
	}
	got, e := control(path, "status", "")
	if e != nil || got.PID != os.Getpid() || len(got.Usage) != 1 || got.Usage[0].Bytes != 42 {
		t.Fatal(got, e)
	}
	if _, e = control(path, "reset", c.ID); e != nil || acc.Usage(c.ID).Bytes != 0 {
		t.Fatal("reset", e)
	}
	for _, a := range []string{"probe", "reset", "invalid"} {
		if _, e = control(path, a, ""); e == nil {
			t.Fatal(a)
		}
	}
	if e = os.Chmod(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = state.listen(path + "x"); e == nil {
		t.Fatal("public directory")
	}
}
func TestPanelTotals(t *testing.T) {
	d, w, m := totals(map[string]int64{"2026-03-02": 1, "2026-03-01": 2, "2026-02-24": 4, "2026-02-23": 8, "2026-03-03": 16}, time.Date(2026, 3, 2, 23, 0, 0, 0, time.UTC))
	if d != 1 || w != 7 || m != 3 {
		t.Fatal(d, w, m)
	}
}
func TestPanelRestore(t *testing.T) {
	b := panelBackup{Kind: backupType, Files: map[string][]byte{
		serverFile:     []byte(`{"clients_file":"/etc/masquevpn/clients.json","acme":{"domains":["vpn.test"]},"pool4":"10.66.0.0/24","pool6":"fd66::/64"}`),
		clientRegistry: []byte(`{"version":1,"clients":[]}`),
	}}
	files, e := b.restoreFiles()
	if e != nil {
		t.Fatal(e)
	}
	if v, ok := files[relayFile]; !ok || v != nil {
		t.Fatal("direct restore retained relay")
	}
	for _, path := range []string{serverBin, "/var/lib/masquevpn/acme/../file", clientRegistry, clientRegistry + ".usage"} {
		original := b.Files[path]
		b.Files[path] = []byte("invalid")
		if _, e = b.restoreFiles(); e == nil {
			t.Fatal(path)
		}
		if original == nil {
			delete(b.Files, path)
		} else {
			b.Files[path] = original
		}
	}
}
func TestPanelService(t *testing.T) {
	raw := []byte("[Service]\nExecStart=" + serverBin + " -config " + serverFile + "\nRestart=on-failure\n")
	via, e := serviceWithRelay(raw, true)
	if e != nil || !bytes.Contains(via, []byte("-upstream-quic "+relayFile)) {
		t.Fatal(e)
	}
	direct, e := serviceWithRelay(via, false)
	if e != nil || !bytes.Equal(direct, raw) {
		t.Fatal(e)
	}
	if _, e = serviceWithRelay([]byte("ExecStart=/bin/true\n"), true); e == nil {
		t.Fatal("unknown unit")
	}
}
func TestPanelUpdate(t *testing.T) {
	if !releaseTag("v1.4.0") || releaseTag("v1.3.2") || releaseTag("v1.4.1/a") || releaseTag("v01.4.0") {
		t.Fatal("tag")
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	paths := packagePaths()
	paths["../bad"] = "/tmp/bad"
	for name := range paths {
		if e := w.WriteHeader(&tar.Header{Name: "masquevpn-vps/" + name, Size: 1, Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e := w.Write([]byte("x")); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := verifiedFiles(buf.Bytes(), nil); e == nil {
		t.Fatal("no checksum")
	}
	sums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(buf.Bytes()), archiveName)
	files, e := verifiedFiles(buf.Bytes(), sums)
	if e != nil || len(files) != 3 || string(files[serverBin]) != "x" || files["/tmp/bad"] != nil {
		t.Fatal(files, e)
	}
}
