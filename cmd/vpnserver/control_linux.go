package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/soways11/masquevpn/internal/acme"
	"github.com/soways11/masquevpn/internal/clients"
	"github.com/soways11/masquevpn/internal/masque"
	"github.com/soways11/masquevpn/internal/session"
	"github.com/soways11/masquevpn/internal/version"
	"golang.org/x/sys/unix"
)

const panelSocket = "/run/masquevpn/panel.sock"

type controlState struct {
	handler  *masque.Handler
	registry *clients.Registry
	account  *clients.Accountant
	acme     *acme.Manager
	tls      *tls.Config
	upstream atomic.Pointer[session.Session]
}
type controlRequest struct{ Action, ID string }
type runtimeStatus struct {
	Error, Version, Host    string
	PID, Closed, Reconnects int
	CertificateUntil        time.Time
	Active                  map[string]int
	Usage                   []clients.Usage
	Daily                   map[string]int64
	Relay                   []netip.Prefix
	Traffic                 masque.Stats
	Probe                   time.Duration
}

func (s *controlState) execute(req controlRequest) (st runtimeStatus, err error) {
	st.Version = version.Version
	st.PID = os.Getpid()
	up := s.upstream.Load()
	switch req.Action {
	case "reload":
		if s.registry == nil {
			return st, errors.New("нет реестра")
		}
		revoked, e := s.registry.Reload()
		if e != nil {
			return st, e
		}
		for _, id := range revoked {
			st.Closed += s.handler.CloseClient(id)
		}
		return st, nil
	case "disconnect", "reset":
		if s.registry == nil {
			return st, errors.New("нет реестра")
		}
		if _, ok := s.registry.Lookup(req.ID); !ok {
			return st, errors.New("нет такого клиента")
		}
		if req.Action == "disconnect" {
			st.Closed = s.handler.CloseClient(req.ID)
			return st, nil
		}
		s.account.Reset(req.ID)
		return st, s.account.Save()
	case "save":
		if s.account != nil {
			return st, s.account.Save()
		}
		return st, nil
	case "probe", "reconnect":
		if up == nil {
			return st, errors.New("нет соединения с выходом")
		}
		conn := up.Current()
		if conn == nil {
			return st, errors.New("нет соединения с выходом")
		}
		if req.Action == "reconnect" {
			return st, conn.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		start := time.Now()
		if err := conn.Probe(ctx); err != nil {
			return st, err
		}
		st.Probe = time.Since(start)
	case "live":
		st.Active = s.handler.ActiveClients()
		return st, nil
	case "status", "ready":
	default:
		return st, errors.New("неизвестная команда панели")
	}
	var cert *tls.Certificate
	if s.acme != nil {
		cert = s.acme.Certificate()
	} else if s.tls != nil && s.tls.GetCertificate != nil {
		cert, err = s.tls.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			return st, err
		}
	}
	if cert != nil && len(cert.Certificate) > 0 {
		st.Host = certHost(cert)
		if leaf, e := x509.ParseCertificate(cert.Certificate[0]); e == nil && !time.Now().Before(leaf.NotBefore) {
			st.CertificateUntil = leaf.NotAfter
		}
	}
	if up != nil {
		if c := up.Current(); c != nil {
			select {
			case <-c.Done():
			default:
				st.Relay = c.AssignedPrefixes()
			}
		}
		st.Reconnects = up.Reconnects()
		st.Traffic = up.Stats()
	}
	if req.Action != "ready" {
		st.Active = s.handler.ActiveClients()
		if s.account != nil {
			st.Daily = s.account.Daily()
			st.Usage = s.account.All()
		}
	}
	return st, nil
}

// Один короткий запрос на подключение. Каталог и сокет доступны только root.
// Здесь нет выполнения команд оболочки, передачи ключей или сетевого слушателя.
func (s *controlState) listen(path string) (func(), error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	var info unix.Stat_t
	if err := unix.Lstat(dir, &info); err != nil {
		return nil, err
	}
	if info.Uid != uint32(os.Geteuid()) || info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Mode&0077 != 0 {
		return nil, fmt.Errorf("проверьте владельца и права 0700 на %s", dir)
	}
	if fi, e := os.Lstat(path); e == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("путь сокета занят")
		}
		c, e := net.DialTimeout("unix", path, time.Second)
		if e == nil {
			c.Close()
			return nil, errors.New("сокет уже используется")
		}
		if !errors.Is(e, unix.ECONNREFUSED) {
			return nil, e
		}
		if e = os.Remove(path); e != nil {
			return nil, e
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(6 * time.Second))
			var req controlRequest
			if json.NewDecoder(io.LimitReader(c, 2048)).Decode(&req) == nil {
				st, err := s.execute(req)
				if err != nil {
					st.Error = err.Error()
				}
				if err := json.NewEncoder(c).Encode(st); err != nil {
					slog.Debug("ответ панели", "err", err)
				}
			}
			c.Close()
		}
	}()
	return func() { ln.Close(); <-done }, nil
}

func control(path, action, id string) (st runtimeStatus, err error) {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return st, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(7 * time.Second))
	if err = json.NewEncoder(c).Encode(controlRequest{action, id}); err != nil {
		return st, err
	}
	if err = json.NewDecoder(io.LimitReader(c, 32<<20)).Decode(&st); err != nil {
		return st, err
	}
	if st.Error != "" {
		return st, errors.New(st.Error)
	}
	return st, nil
}
