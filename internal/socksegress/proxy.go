package socksegress

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/things-go/go-socks5/statute"
)

const handshakeTimeout = 10 * time.Second
const maxConnections = 1024

// DialFunc returns a stream for TCP or a connected datagram socket for UDP.
type DialFunc func(context.Context, string, string) (net.Conn, error)

func NewUpstream(p Profile) (DialFunc, error) {
	tlsConf, err := p.tlsConfig()
	if err != nil {
		return nil, err
	}
	dialer := &tls.Dialer{Config: tlsConf}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		conn, err := dialer.DialContext(ctx, "tcp", p.Address)
		if err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		err = clientRequest(conn.(*tls.Conn), p, network, address)
		if !stop() && err == nil {
			err = ctx.Err()
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		if network == "udp" {
			return &datagramConn{Conn: conn}, nil
		}
		return conn, nil
	}, nil
}

func clientRequest(conn *tls.Conn, p Profile, network, address string) error {
	cmd := statute.CommandConnect
	if network == "udp" {
		if conn.ConnectionState().NegotiatedProtocol != alpn {
			return errors.New("SOCKS5: выходной сервер не поддерживает UDP через TLS")
		}
		cmd = statute.CommandAssociate
	}
	dst, err := statute.ParseAddrSpec(address)
	if err != nil {
		return err
	}
	if _, err := conn.Write([]byte{statute.VersionSocks5, 1, statute.MethodUserPassAuth}); err != nil {
		return err
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if response != [2]byte{statute.VersionSocks5, statute.MethodUserPassAuth} {
		return errors.New("SOCKS5: сервер не принял аутентификацию")
	}
	auth := statute.NewUserPassRequest(statute.UserPassAuthVersion, []byte(p.Username), []byte(p.Password))
	if _, err := conn.Write(auth.Bytes()); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, response[:]); err != nil {
		return err
	}
	if response != [2]byte{statute.UserPassAuthVersion, statute.AuthSuccess} {
		return errors.New("SOCKS5: неверные учётные данные")
	}
	req := statute.Request{Version: statute.VersionSocks5, Command: cmd, DstAddr: dst}
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}
	reply, err := statute.ParseReply(conn)
	if err != nil {
		return err
	}
	if reply.Response != statute.RepSuccess {
		return fmt.Errorf("SOCKS5: выходной сервер отклонил запрос (код %d)", reply.Response)
	}
	return nil
}

// Listen starts the authenticated SOCKS5 listener. The caller owns its lifetime.
func Listen(ctx context.Context, cfg ServerConfig, dial DialFunc) (net.Listener, error) {
	tlsConf, err := cfg.serverTLS()
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", cfg.Listen, tlsConf)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		defer ln.Close()
		stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
		defer stop()
		active := make(chan struct{}, maxConnections)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case active <- struct{}{}:
				go func() {
					defer func() { <-active }()
					serve(ctx, conn.(*tls.Conn), cfg.Profile, dial)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return ln, nil
}

func serve(ctx context.Context, conn *tls.Conn, creds Profile, dial DialFunc) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	ctxDial, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	deadline, _ := ctxDial.Deadline()
	_ = conn.SetDeadline(deadline)
	if !authenticate(conn, creds) {
		return
	}
	req, err := statute.ParseRequest(conn)
	if err != nil || req.Reserved != 0 {
		return
	}
	network := "tcp"
	switch {
	case req.Command == statute.CommandConnect:
	case req.Command == statute.CommandAssociate && conn.ConnectionState().NegotiatedProtocol == alpn:
		network = "udp"
	default:
		_ = reply(conn, statute.RepCommandNotSupported)
		return
	}
	if req.DstAddr.Port == 0 || req.DstAddr.IP == nil && req.DstAddr.FQDN == "" {
		_ = reply(conn, statute.RepAddrTypeNotSupported)
		return
	}
	remote, err := dial(ctxDial, network, req.DstAddr.String())
	if err != nil {
		_ = reply(conn, statute.RepHostUnreachable)
		return
	}
	defer remote.Close()
	if err := reply(conn, statute.RepSuccess); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if network == "udp" {
		RelayUDP(ctx, &datagramConn{Conn: conn}, remote)
	} else {
		RelayTCP(ctx, conn, remote)
	}
}

func authenticate(conn net.Conn, creds Profile) bool {
	m, err := statute.ParseMethodRequest(conn)
	if err != nil || m.Ver != statute.VersionSocks5 {
		return false
	}
	if !slices.Contains(m.Methods, statute.MethodUserPassAuth) {
		_, _ = conn.Write([]byte{statute.VersionSocks5, statute.MethodNoAcceptable})
		return false
	}
	if _, err := conn.Write([]byte{statute.VersionSocks5, statute.MethodUserPassAuth}); err != nil {
		return false
	}
	p, err := statute.ParseUserPassRequest(conn)
	if err != nil {
		return false
	}
	valid := subtle.ConstantTimeCompare(p.User, []byte(creds.Username)) & subtle.ConstantTimeCompare(p.Pass, []byte(creds.Password))
	status := statute.AuthFailure
	if valid == 1 {
		status = statute.AuthSuccess
	}
	_, err = conn.Write([]byte{statute.UserPassAuthVersion, status})
	return err == nil && valid == 1
}

func reply(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{statute.VersionSocks5, status, 0, statute.ATYPIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// UDP uses a SOCKS5 association to a fixed destination and length-prefixed
// datagrams in the authenticated TLS stream. ALPN distinguishes it from the
// RFC 1928 UDP relay, which sends datagrams outside the TCP control channel.
type datagramConn struct{ net.Conn }

func (c *datagramConn) Read(p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > len(p) {
		return 0, io.ErrShortBuffer
	}
	return io.ReadFull(c.Conn, p[:n])
}

func (c *datagramConn) Write(p []byte) (int, error) {
	if len(p) > 65527 {
		return 0, errors.New("UDP: слишком большая датаграмма")
	}
	frame := make([]byte, len(p)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(p)))
	copy(frame[2:], p)
	if _, err := c.Conn.Write(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

func RelayTCP(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	done := make(chan struct{})
	copyTo := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if w, ok := dst.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}
	go func() { defer close(done); copyTo(a, b) }()
	copyTo(b, a)
	<-done
}

func RelayUDP(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	refresh := func() {
		deadline := time.Now().Add(90 * time.Second)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	refresh()
	copyTo := func(dst, src net.Conn) {
		defer dst.Close()
		defer src.Close()
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
			refresh()
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); copyTo(a, b) }()
	copyTo(b, a)
	<-done
}

// DirectDial resolves names once and connects only to the checked addresses.
func DirectDial(allowed func(netip.Addr) bool) DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
		}
		dialer := net.Dialer{FallbackDelay: -1}
		for _, ip := range ips {
			if !allowed(ip.Unmap()) {
				continue
			}
			var conn net.Conn
			conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("назначение SOCKS5 запрещено")
	}
}
