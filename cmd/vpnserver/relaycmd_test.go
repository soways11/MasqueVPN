package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayImportKeepsVPNProfileAndRejectsLegacyProxy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	profile := fmt.Sprintf(`{"server":"exit.example.test:443,8443","auth_key":%q,"transport":"utls"}`, secret)
	link := "masquevpn://" + base64.RawURLEncoding.EncodeToString([]byte(profile))
	command := func(input string) int {
		return relayCommand([]string{"import", "-out", path, "-local-host", "entry.example.test"}, strings.NewReader(input), io.Discard)
	}
	if rc := command(link); rc != 0 {
		t.Fatalf("QUIC import exit %d", rc)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("missing imported file: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadRelay(path)
	if err != nil || cfg == nil || cfg.Transport != "quic" || cfg.Server != "exit.example.test:443,8443" {
		t.Fatalf("did not load the QUIC relay profile: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(profile, "exit.example.test", "ENTRY.example.test.", 1),
		`{"version":1,"address":"old.example.test:1080","username":"masquevpn","password":"old"}`,
	} {
		if rc := command(bad); rc == 0 {
			t.Fatal("accepted an invalid relay profile")
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
			t.Fatal("rejected import replaced the existing relay profile")
		}
	}
	if _, err := loadRelay(path + ".missing"); err == nil {
		t.Fatal("missing configured relay silently enabled direct egress")
	}
}
