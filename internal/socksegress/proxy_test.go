package socksegress

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func startTestProxy(t *testing.T, dial DialFunc) Profile {
	t.Helper()
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reserved.Addr().String()
	reserved.Close()
	cfg, err := newServer(addr, addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(t.Context(), cfg, dial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return cfg.Profile
}

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func echoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], src)
		}
	}()
	return pc.LocalAddr().String()
}

func assertEcho(t *testing.T, conn net.Conn, data string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	n, err := io.ReadFull(conn, got)
	if err != nil || string(got[:n]) != data {
		t.Fatalf("round trip got %q, err=%v", got[:n], err)
	}
}

func TestTwoServersRelayTCPAndUDP(t *testing.T) {
	dialer := new(net.Dialer)
	exit := startTestProxy(t, dialer.DialContext)
	exitDial, err := NewUpstream(exit)
	if err != nil {
		t.Fatal(err)
	}
	entry := startTestProxy(t, exitDial)
	entryDial, err := NewUpstream(entry)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("TCP domain", func(t *testing.T) {
		_, port, _ := net.SplitHostPort(echoTCP(t))
		c, err := entryDial(t.Context(), "tcp", net.JoinHostPort("localhost", port))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		assertEcho(t, c, "TCP through both servers")
	})
	t.Run("UDP boundaries", func(t *testing.T) {
		c, err := entryDial(t.Context(), "udp", echoUDP(t))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		packets := []string{"first", "third packet"}
		if runtime.GOOS != "windows" {
			// On Windows, Go's connected UDPConn.Write returns without
			// sending a zero-length payload.
			packets = []string{"first", "", "third packet"}
		}
		for _, v := range packets {
			if _, err := c.Write([]byte(v)); err != nil {
				t.Fatal(err)
			}
		}
		p := make([]byte, 100)
		for _, want := range packets {
			n, err := c.Read(p)
			if err != nil || string(p[:n]) != want {
				t.Fatalf("got %q, err=%v, want %q", p[:n], err, want)
			}
		}
	})
}

func TestWrongCredentialsAndCertificateNeverDialDestination(t *testing.T) {
	called := make(chan struct{}, 1)
	p := startTestProxy(t, func(context.Context, string, string) (net.Conn, error) {
		called <- struct{}{}
		return nil, net.ErrClosed
	})
	other, err := newServer(p.Address, p.Address)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Profile){
		func(p *Profile) { p.Password += "bad" },
		func(p *Profile) { p.Certificate = other.Certificate },
	} {
		bad := p
		edit(&bad)
		dial, err := NewUpstream(bad)
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := dial(t.Context(), "tcp", "127.0.0.1:9"); err == nil {
			conn.Close()
			t.Fatal("accepted invalid credentials or certificate")
		}
	}
	select {
	case <-called:
		t.Fatal("contacted destination without authentication")
	default:
	}
}

func TestInitKeepsCredentialsAndRecreatesExport(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, ":1080", "example.test:1080"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ClientFile)
	first, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, ":1080", "example.test:1080"); err != nil {
		t.Fatal(err)
	}
	if second, err := LoadProfile(path); err != nil || first != second {
		t.Fatalf("reinstall changed credentials, err=%v", err)
	}
	for _, name := range []string{ClientFile, ServerFile} {
		stat, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && stat.Mode().Perm()&0077 != 0 {
			t.Fatalf("%s is accessible to other users", name)
		}
	}
}
