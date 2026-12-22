//go:build linux

package netsetup

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	RelayIface    = "masquevpn-out"
	RelayMark     = 0x7444
	RelayTable    = 7444
	RelayFilter   = "masquevpn_relay"
	relayPriority = 7438
	relayProtocol = 0xfd
)

// RelayRoutes installs policy routes for VPN ingress and marked replies.
// The egress TUN stays unnumbered so an upstream lease can overlap the local
// VPN pool without creating a conflicting local route.
func RelayRoutes(ingress string, gateways []netip.Prefix, log *slog.Logger) (func() error, error) {
	up, err := linkByName(RelayIface)
	if err != nil {
		return nil, err
	}
	down, err := linkByName(ingress)
	if err != nil {
		return nil, err
	}
	// Validate the reverse path of inner replies using the same policy
	// table as their request. The main table points towards the physical
	// uplink and Linux can reject local replies on an unnumbered TUN.
	if err := SetSysctl("net.ipv4.conf."+RelayIface+".src_valid_mark", "1"); err != nil {
		return nil, err
	}
	var routes []*netlink.Route
	var rules []*netlink.Rule
	cleanup := func() error {
		var errs []error
		for _, rule := range rules {
			if err := netlink.RuleDel(rule); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
		}
		for _, route := range routes {
			if err := netlink.RouteDel(route); err != nil && !errors.Is(err, unix.ESRCH) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, gw := range gateways {
		family, zero := netlink.FAMILY_V4, netip.IPv4Unspecified()
		if gw.Addr().Is6() {
			family, zero = netlink.FAMILY_V6, netip.IPv6Unspecified()
		}
		existing, err := netlink.RouteListFiltered(family, &netlink.Route{Table: RelayTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			_ = cleanup()
			return nil, err
		}
		for _, r := range existing {
			if r.Protocol != relayProtocol {
				_ = cleanup()
				return nil, fmt.Errorf("таблица маршрутов %d уже занята", RelayTable)
			}
		}
		for _, route := range []*netlink.Route{
			{LinkIndex: up.Attrs().Index, Dst: ipNet(netip.PrefixFrom(zero, 0)), Table: RelayTable, Family: family, Scope: netlink.SCOPE_LINK, Protocol: relayProtocol},
			{LinkIndex: down.Attrs().Index, Dst: ipNet(gw.Masked()), Table: RelayTable, Family: family, Scope: netlink.SCOPE_LINK, Protocol: relayProtocol},
		} {
			if err := netlink.RouteReplace(route); err != nil {
				_ = cleanup()
				return nil, err
			}
			routes = append(routes, route)
		}
		for _, markRule := range []bool{false, true} {
			rule := netlink.NewRule()
			rule.Family, rule.Table, rule.Priority, rule.Protocol = family, RelayTable, relayPriority, relayProtocol
			if markRule {
				mask := uint32(0xffffffff)
				rule.Mark, rule.Mask = RelayMark, &mask
			} else {
				rule.IifName = ingress
			}
			// An identical rule can remain after a forced process stop.
			if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
				_ = cleanup()
				return nil, err
			}
			rules = append(rules, rule)
		}
	}
	// Сетевые службы могут удалить policy rules при обновлении сети,
	// оставив маршруты и само QUIC-соединение в рабочем состоянии.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				restored := 0
				for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
					if !slices.ContainsFunc(routes, func(r *netlink.Route) bool { return r.Family == family }) {
						continue
					}
					n, err := repairRelayFamily(family, routes, rules)
					restored += n
					if err != nil {
						log.Warn("восстановление маршрутизации QUIC-выхода", "family", family, "err", err)
					}
				}
				if restored > 0 {
					log.Warn("восстановлены правила QUIC-выхода", "table", RelayTable, "count", restored)
				}
			}
		}
	}()
	return func() error {
		cancel()
		<-done
		return cleanup()
	}, nil
}

// Read each family once. Use exclusive adds so concurrent network changes
// are never overwritten, even if a rule appears between the dump and add.
func repairRelayFamily(family int, routes []*netlink.Route, rules []*netlink.Rule) (int, error) {
	existing, err := netlink.RouteListFiltered(family, &netlink.Route{Table: RelayTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, err
	}
	for _, r := range existing {
		if r.Protocol != relayProtocol {
			return 0, fmt.Errorf("посторонний маршрут в таблице %d", RelayTable)
		}
	}
	count := 0
	for _, r := range routes {
		if r.Family != family {
			continue
		}
		if slices.ContainsFunc(existing, func(got netlink.Route) bool {
			bits, _ := r.Dst.Mask.Size()
			return got.LinkIndex == r.LinkIndex && (got.Dst == nil && bits == 0 || got.Dst.String() == r.Dst.String())
		}) {
			continue
		}
		if err := netlink.RouteAdd(r); err == nil {
			count++
		} else if !errors.Is(err, unix.EEXIST) {
			return count, err
		}
	}
	current, err := netlink.RuleList(family)
	if err != nil {
		return count, err
	}
	for _, rule := range rules {
		if rule.Family != family {
			continue
		}
		if slices.ContainsFunc(current, func(got netlink.Rule) bool {
			return got.Table == rule.Table && got.Priority == rule.Priority && got.Mark == rule.Mark && got.IifName == rule.IifName && got.Protocol == rule.Protocol
		}) {
			continue
		}
		if err := netlink.RuleAdd(rule); err == nil {
			count++
		} else if !errors.Is(err, unix.EEXIST) {
			return count, err
		}
	}
	return count, nil
}

// SetRelayLease replaces the guard and SNAT in one nftables transaction. No
// lease means no forwarding to the relay, including during startup.
func SetRelayLease(ingress string, gateways, lease []netip.Prefix) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	if err := deleteRelayTable(c); err != nil {
		return err
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: RelayFilter})
	chain := func(name string, hook *nftables.ChainHook, kind nftables.ChainType, priority *nftables.ChainPriority) *nftables.Chain {
		return c.AddChain(&nftables.Chain{Name: name, Table: table, Type: kind, Hooknum: hook, Priority: priority})
	}
	fwd := chain("forward", nftables.ChainHookForward, nftables.ChainTypeFilter, nftables.ChainPriorityFilter)
	in := chain("input", nftables.ChainHookInput, nftables.ChainTypeFilter, nftables.ChainPriorityFilter)
	pre := chain("prerouting", nftables.ChainHookPrerouting, nftables.ChainTypeFilter, nftables.ChainPriorityMangle)
	post := chain("postrouting", nftables.ChainHookPostrouting, nftables.ChainTypeNAT, nftables.ChainPriorityNATSource)
	iface := func(key expr.MetaKey, name string) []expr.Any {
		return relayMatch(key, ifname(name))
	}
	incoming := iface(expr.MetaKeyIIFNAME, ingress)
	fromUp := iface(expr.MetaKeyIIFNAME, RelayIface)
	toUp := iface(expr.MetaKeyOIFNAME, RelayIface)
	toPeer := iface(expr.MetaKeyOIFNAME, ingress)
	mark := binary.NativeEndian.AppendUint32(nil, RelayMark)
	add := func(ch *nftables.Chain, a, b []expr.Any, tail ...expr.Any) {
		all := append(append(append([]expr.Any{}, a...), b...), tail...)
		c.AddRule(&nftables.Rule{Table: table, Chain: ch, Exprs: all})
	}
	accept, drop := &expr.Verdict{Kind: expr.VerdictAccept}, &expr.Verdict{Kind: expr.VerdictDrop}
	add(pre, fromUp, nil, &expr.Immediate{Register: 1, Data: mark},
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true})
	stateMask := binary.NativeEndian.AppendUint32(nil, expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED)
	add(in, fromUp, nil, drop)
	add(fwd, fromUp, nil,
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: stateMask, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)}, accept)
	add(fwd, fromUp, nil, drop)
	// The ordinary ingress filter makes the peer decision independently.
	add(fwd, incoming, toPeer, accept)
	for _, addr := range relayLeaseAddresses(gateways, lease) {
		proto := byte(unix.NFPROTO_IPV4)
		if addr.Is6() {
			proto = unix.NFPROTO_IPV6
		}
		family := relayMatch(expr.MetaKeyNFPROTO, []byte{proto})
		add(fwd, incoming, toUp, append(family, accept)...)
		add(post, toUp, family, &expr.Immediate{Register: 1, Data: addr.AsSlice()},
			&expr.NAT{Type: expr.NATTypeSourceNAT, Family: uint32(proto), RegAddrMin: 1, RegAddrMax: 1})
	}
	add(fwd, incoming, nil, drop)
	return c.Flush()
}

func relayMatch(key expr.MetaKey, data []byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}}
}

func relayLeaseAddresses(gateways, lease []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, gw := range gateways {
		for _, p := range lease {
			if p.IsSingleIP() && p.Addr().BitLen() == gw.Addr().BitLen() {
				out = append(out, p.Addr())
				break
			}
		}
	}
	return out
}

func deleteRelayTable(c *nftables.Conn) error {
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if table.Name == RelayFilter {
			c.DelTable(table)
		}
	}
	return nil
}

func RemoveRelayFilter() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	if err := deleteRelayTable(c); err != nil {
		return err
	}
	return c.Flush()
}

// ClearRelayRouting removes rules and routes owned by a stopped relay. The
// protocol and table markers keep unrelated routing configuration untouched.
func ClearRelayRouting() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if family == netlink.FAMILY_V6 && !IPv6Available() {
			continue
		}
		rules, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		for i := range rules {
			r := &rules[i]
			if r.Protocol == relayProtocol && r.Table == RelayTable && r.Priority == relayPriority {
				if err := netlink.RuleDel(r); err != nil && !errors.Is(err, unix.ENOENT) {
					return err
				}
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: RelayTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for i := range routes {
			if routes[i].Protocol == relayProtocol {
				if err := netlink.RouteDel(&routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
					return err
				}
			}
		}
	}
	return RemoveRelayFilter()
}
