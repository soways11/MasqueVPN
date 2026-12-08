//go:build linux

package socksegress

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/soways11/masquevpn/internal/tun"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// proxyDevice keeps gateway and optional client-to-client traffic on the
// existing TUN. Everything else terminates in a user-space TCP/UDP stack;
// there is no kernel route or NAT for these packets.
type proxyDevice struct {
	tun.Device
	ctx     context.Context
	cancel  context.CancelFunc
	pools   []netip.Prefix
	link    *channel.Endpoint
	stack   *stack.Stack
	packets chan []byte
	readErr chan error
	mu      sync.RWMutex // serialize packet injection against stack shutdown
	once    sync.Once
}

func RouteDevice(ctx context.Context, dev tun.Device, pools []netip.Prefix, dial DialFunc) (tun.Device, error) {
	ctx, cancel := context.WithCancel(ctx)
	link := channel.New(512, uint32(dev.MTU()), "")
	h := &flowHandler{ctx: ctx, dial: dial, active: make(chan struct{}, maxConnections)}
	s, err := core.CreateStack(&core.Config{LinkEndpoint: link, TransportHandler: h})
	if err != nil {
		cancel()
		link.Close()
		return nil, err
	}
	d := &proxyDevice{Device: dev, ctx: ctx, cancel: cancel, pools: pools, link: link, stack: s,
		packets: make(chan []byte, 512), readErr: make(chan error, 1)}
	go d.readKernel()
	go d.readStack()
	return d, nil
}

func (d *proxyDevice) deliver(p []byte) {
	select {
	case d.packets <- p:
	default: // bounded queue, as with the kernel TUN
	}
}

func (d *proxyDevice) readKernel() {
	buf := make([]byte, 65535)
	for d.ctx.Err() == nil {
		n, err := d.Device.Read(buf)
		if err != nil {
			d.readErr <- err
			return
		}
		d.deliver(slices.Clone(buf[:n]))
	}
}

func (d *proxyDevice) readStack() {
	for d.ctx.Err() == nil {
		pkt := d.link.ReadContext(d.ctx)
		if pkt == nil {
			return
		}
		p := make([]byte, 0, pkt.Size())
		for _, part := range pkt.AsSlices() {
			p = append(p, part...)
		}
		pkt.DecRef()
		d.deliver(p)
	}
}

func (d *proxyDevice) Read(p []byte) (int, error) {
	select {
	case <-d.ctx.Done():
		return 0, tun.ErrClosed
	case err := <-d.readErr:
		return 0, err
	case packet := <-d.packets:
		if len(p) < len(packet) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, packet), nil
	}
}

func (d *proxyDevice) Write(p []byte) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.ctx.Err() != nil {
		return 0, tun.ErrClosed
	}
	var protocol tcpip.NetworkProtocolNumber
	var dst netip.Addr
	switch {
	case len(p) >= header.IPv4MinimumSize && p[0]>>4 == 4:
		protocol = header.IPv4ProtocolNumber
		dst = netip.AddrFrom4([4]byte(p[16:20]))
	case len(p) >= header.IPv6MinimumSize && p[0]>>4 == 6:
		protocol = header.IPv6ProtocolNumber
		dst = netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return len(p), nil
	}
	for _, pool := range d.pools {
		if pool.Contains(dst) {
			return d.Device.Write(p)
		}
	}
	// The SOCKS relay only handles TCP and UDP. In particular do not have
	// the local stack answer external echo requests on behalf of the exit.
	if protocol == header.IPv4ProtocolNumber && p[9] == byte(header.ICMPv4ProtocolNumber) ||
		protocol == header.IPv6ProtocolNumber && p[6] == byte(header.ICMPv6ProtocolNumber) {
		return len(p), nil
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	d.link.InjectInbound(protocol, pkt)
	pkt.DecRef()
	return len(p), nil
}

func (d *proxyDevice) Close() error {
	var err error
	d.once.Do(func() {
		d.cancel()
		err = d.Device.Close() // unblock an in-flight kernel read or write
		d.mu.Lock()
		defer d.mu.Unlock()
		d.stack.Destroy()
		d.link.Close()
	})
	return err
}

type flowHandler struct {
	ctx    context.Context
	dial   DialFunc
	active chan struct{}
}

func (h *flowHandler) HandleTCP(conn adapter.TCPConn) { h.start(conn, "tcp", conn.ID(), RelayTCP) }
func (h *flowHandler) HandleUDP(conn adapter.UDPConn) { h.start(conn, "udp", conn.ID(), RelayUDP) }

func (h *flowHandler) start(conn net.Conn, network string, id *stack.TransportEndpointID, relay func(context.Context, net.Conn, net.Conn)) {
	select {
	case h.active <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}
	dst := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
	go func() {
		defer func() { <-h.active }()
		defer conn.Close()
		remote, err := h.dial(h.ctx, network, dst)
		if err != nil {
			return
		}
		defer remote.Close()
		relay(h.ctx, conn, remote)
	}()
}
