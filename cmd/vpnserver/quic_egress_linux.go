//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/soways11/masquevpn/internal/client"
	"github.com/soways11/masquevpn/internal/config"
	"github.com/soways11/masquevpn/internal/netsetup"
	"github.com/soways11/masquevpn/internal/tun"
	"github.com/soways11/masquevpn/internal/tunnel"
)

func startQUICEgress(ctx context.Context, cfg *config.Client, ingress tun.Device, gateways []netip.Prefix, log *slog.Logger, state *controlState) (<-chan error, func(), error) {
	upstream, err := client.NewDialer(cfg, client.Options{Logger: log})
	if err != nil {
		return nil, nil, err
	}
	dev, err := tun.Open(netsetup.RelayIface, ingress.MTU())
	if err != nil {
		return nil, nil, err
	}
	if err := netsetup.ConfigureInterface(dev.Name(), dev.MTU(), nil); err != nil {
		_ = dev.Close()
		return nil, nil, err
	}
	if err := netsetup.SetRelayLease(ingress.Name(), gateways, nil); err != nil {
		_ = dev.Close()
		return nil, nil, err
	}
	removeRoutes, err := netsetup.RelayRoutes(ingress.Name(), gateways, log)
	if err != nil {
		_ = dev.Close()
		_ = netsetup.RemoveRelayFilter()
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var lease []netip.Prefix
	fail := make(chan error, 1)
	report := func(err error) {
		select {
		case fail <- err:
		default:
		}
	}
	setLease := func(next []netip.Prefix) error {
		if slices.Equal(lease, next) {
			return nil
		}
		if err := netsetup.SetRelayLease(ingress.Name(), gateways, next); err != nil {
			return err
		}
		if slices.ContainsFunc(gateways, func(p netip.Prefix) bool { return p.Addr().Is6() }) &&
			!slices.ContainsFunc(next, func(p netip.Prefix) bool { return p.Addr().Is6() && p.IsSingleIP() }) {
			log.Warn("QUIC-выход не выдал IPv6, пересылка IPv6 заблокирована. Проверьте pool6 на выходном сервере")
		}
		lease = slices.Clone(next)
		return nil
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for ctx.Err() == nil {
			dctx, done := context.WithTimeout(ctx, upstream.ConnectTimeout())
			mu.Lock()
			sess, err := upstream.OpenSession(dctx, func(_, next []netip.Prefix) {
				mu.Lock()
				defer mu.Unlock()
				if ctx.Err() == nil {
					if err := setLease(next); err != nil {
						report(fmt.Errorf("обновление адреса QUIC-выхода: %w", err))
					}
				}
			})
			done()
			if err == nil {
				err = setLease(sess.Prefixes())
				mu.Unlock()
				if err != nil {
					_ = sess.Close()
					report(err)
					return
				}
				state.upstream.Store(sess)
				defer state.upstream.Store(nil)
				log.Info("QUIC-выход подключён", "server", cfg.Server, "addresses", sess.Prefixes())
				if err := tunnel.RunClient(ctx, dev, sess, tunnel.ClientOptions{Logger: log}); ctx.Err() == nil {
					if err == nil {
						err = errors.New("туннель закрыт")
					}
					report(err)
				}
				return
			}
			mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			log.Warn("QUIC-выход недоступен", "server", cfg.Server, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()

	stop := func() {
		cancel()
		<-finished
		_ = dev.Close()
		if err := errors.Join(removeRoutes(), netsetup.RemoveRelayFilter()); err != nil {
			log.Warn("снятие QUIC-маршрутизации", "err", err)
		}
	}
	return fail, stop, nil
}
