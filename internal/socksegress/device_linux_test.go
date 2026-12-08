//go:build linux

package socksegress

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soways11/masquevpn/internal/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type testTUN struct {
	closed chan struct{}
	once   sync.Once
	writes atomic.Int32
}

func (*testTUN) MTU() int                      { return 1280 }
func (*testTUN) Name() string                  { return "test-tun" }
func (t *testTUN) Read([]byte) (int, error)    { <-t.closed; return 0, tun.ErrClosed }
func (t *testTUN) Write(b []byte) (int, error) { t.writes.Add(1); return len(b), nil }
func (t *testTUN) Close() error                { t.once.Do(func() { close(t.closed) }); return nil }

func TestVPNPacketsUseSOCKSAndNeverFallBackToTUN(t *testing.T) {
	tcpTarget, udpTarget := echoTCP(t), echoUDP(t)
	exit := startTestProxy(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := tcpTarget
		if network == "udp" {
			target = udpTarget
		}
		if addr != "198.51.100.1:8080" {
			return nil, net.ErrClosed
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	})
	dial, err := NewUpstream(exit)
	if err != nil {
		t.Fatal(err)
	}
	kernel := &testTUN{closed: make(chan struct{})}
	dev, err := RouteDevice(t.Context(), kernel, []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24")}, dial)
	if err != nil {
		t.Fatal(err)
	}

	client := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(64, 1280, "")
	const nic = 1
	if err := client.CreateNIC(nic, link); err != nil {
		t.Fatal(err)
	}
	if err := client.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 66, 0, 2}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{}, 2)
	defer func() {
		cancel()
		_ = dev.Close()
		<-done
		<-done
		client.Destroy()
		link.Close()
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			_, _ = dev.Write(v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
			link.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	dst := tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 1}), Port: 8080}
	t.Run("TCP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := gonet.DialTCPWithBind(ctx, client, tcpip.FullAddress{}, dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		assertEcho(t, c, "TCP VPN flow")
	})
	t.Run("UDP", func(t *testing.T) {
		c, err := gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		assertEcho(t, c, "UDP VPN flow")
	})
	t.Run("exit rejects destination", func(t *testing.T) {
		blocked := dst
		blocked.Port++
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := gonet.DialTCPWithBind(ctx, client, tcpip.FullAddress{}, blocked, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection to rejected destination stayed open")
		} else if err, ok := err.(net.Error); ok && err.Timeout() {
			t.Fatal("rejected session did not close")
		}
	})
	if n := kernel.writes.Load(); n != 0 {
		t.Fatal("internet packets reached kernel TUN: " + strconv.Itoa(int(n)))
	}
}
