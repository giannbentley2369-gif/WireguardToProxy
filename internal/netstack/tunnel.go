package netstack

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/logs"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

type EngineConfig struct {
	ListenHost           string
	ProxyUsername        string
	ProxyPassword        string
	BootstrapDNS         string
	BootstrapDNSProtocol string
	TunnelDNSFallback    string
	DefaultMTU           int
	DefaultKeepalive     int
	LogLevel             string
	IdleTimeout          time.Duration // 0 = always-on, >0 = on-demand sleep after idle
	DirectDomains        []string      // exact domain or .suffix bypassed directly

	UpstreamEnabled bool
	RelayDial       RelayDialer
	OuterDial       DialFunc // dials TCP/UDP via upstream when enabled, else direct on host
}

func ResolveStrategy(conf *wgconf.WireGuardConfig) string {
	v4, v6 := conf.HasIPv4(), conf.HasIPv6()
	if v4 && v6 {
		return "prefer_ipv4"
	}
	if v6 {
		return "ipv6_only"
	}
	return "ipv4_only"
}

func TunnelDNSServer(conf *wgconf.WireGuardConfig, fallback string) string {
	v4, v6 := conf.HasIPv4(), conf.HasIPv6()
	for _, s := range conf.DNS {
		if addr, err := netip.ParseAddr(s); err == nil {
			if (addr.Is4() && v4) || (addr.Is6() && v6) {
				return addr.String()
			}
		}
	}
	return fallback
}

func EffectiveMTU(conf *wgconf.WireGuardConfig, defaultMTU int) int {
	if conf.MTU != nil && *conf.MTU < defaultMTU {
		return *conf.MTU
	}
	return defaultMTU
}

func EffectiveKeepalive(peer wgconf.Peer, defaultKeepalive int) int {
	if peer.PersistentKeepalive != nil {
		return *peer.PersistentKeepalive
	}
	return defaultKeepalive
}

func keyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

type activeStack struct {
	dev      *device.Device
	bind     conn.Bind
	nt       *NetTUN
	resolver *Resolver
	strategy string
	bornAt   time.Time
}

func (a *activeStack) Close() {
	if a.dev != nil {
		a.dev.Close()
	}
	if a.bind != nil {
		_ = a.bind.Close()
	}
	if a.nt != nil {
		_ = a.nt.Close()
	}
}

// TunnelListener hosts one proxy listener on ListenHost:Port and manages its On-Demand WireGuard stack.
type TunnelListener struct {
	ID       int64
	Name     string
	Port     int
	Conf     *wgconf.WireGuardConfig
	ConfHash string

	hub           *logs.Hub
	bootstrapRes  *Resolver
	listener      net.Listener
	acceptStop    chan struct{}
	acceptStopped chan struct{}

	cfgMu sync.RWMutex
	cfg   EngineConfig

	mu             sync.Mutex
	live           *activeStack
	activeConns    int64 // real external client connections
	ephemeralConns int64 // internal Tester connections
	hadRealTraffic bool  // whether current live stack ever served external traffic
	lastActivity   time.Time
	waking         bool
	wakeCond       *sync.Cond
	closed         bool
	lastErr        string
	startedAt      time.Time

	totalConns atomic.Int64
}

func NewTunnelListener(
	id int64,
	name string,
	port int,
	conf *wgconf.WireGuardConfig,
	confHash string,
	cfg EngineConfig,
	bootstrapRes *Resolver,
	hub *logs.Hub,
) *TunnelListener {
	tl := &TunnelListener{
		ID:            id,
		Name:          name,
		Port:          port,
		Conf:          conf,
		ConfHash:      confHash,
		hub:           hub,
		bootstrapRes:  bootstrapRes,
		cfg:           cfg,
		acceptStop:    make(chan struct{}),
		acceptStopped: make(chan struct{}),
	}
	tl.wakeCond = sync.NewCond(&tl.mu)
	return tl
}

func (tl *TunnelListener) StartListener() error {
	cfg := tl.getConfig()
	network := "tcp4"
	if strings.Contains(cfg.ListenHost, ":") {
		network = "tcp6"
	}
	ln, err := net.Listen(network, net.JoinHostPort(cfg.ListenHost, fmt.Sprintf("%d", tl.Port)))
	if err != nil {
		return err
	}
	tl.listener = ln

	// If idle_timeout == 0, bring the WireGuard stack up eagerly; otherwise keep in zero-RAM standby!
	if cfg.IdleTimeout == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		_, err := tl.Acquire(ctx, false)
		cancel()
		if err != nil {
			_ = ln.Close()
			return err
		}
		tl.Release(false)
	}

	go tl.acceptLoop()
	return nil
}

func (tl *TunnelListener) UpdateEngineConfig(cfg EngineConfig, bootstrapRes *Resolver, resetStack bool) {
	tl.cfgMu.Lock()
	tl.cfg = cfg
	tl.cfgMu.Unlock()

	tl.mu.Lock()
	tl.bootstrapRes = bootstrapRes
	var old *activeStack
	if resetStack && tl.live != nil {
		old = tl.live
		tl.live = nil
		tl.hadRealTraffic = false
	}
	tl.mu.Unlock()

	if old != nil {
		old.Close()
	}
}

func (tl *TunnelListener) getConfig() EngineConfig {
	tl.cfgMu.RLock()
	defer tl.cfgMu.RUnlock()
	return tl.cfg
}

// RuntimeState returns "running" when the WireGuard stack is awake in RAM, or "standby" when sleeping on-demand.
func (tl *TunnelListener) RuntimeState() string {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	if tl.closed {
		return "stopped"
	}
	if tl.waking {
		return "starting"
	}
	if tl.live != nil {
		return "running"
	}
	return "standby"
}

func (tl *TunnelListener) IsAwake() bool {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	return tl.live != nil
}

func (tl *TunnelListener) ActiveConnections() int64 {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	return tl.activeConns + tl.ephemeralConns
}

func (tl *TunnelListener) LastError() string {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	return tl.lastErr
}

// Acquire wakes the tunnel stack on-demand if sleeping and increments its reference count.
func (tl *TunnelListener) Acquire(ctx context.Context, ephemeral bool) (*activeStack, error) {
	tl.mu.Lock()
	for tl.waking && !tl.closed {
		tl.wakeCond.Wait()
	}
	if tl.closed {
		tl.mu.Unlock()
		return nil, net.ErrClosed
	}
	if tl.live != nil {
		if ephemeral {
			tl.ephemeralConns++
		} else {
			tl.activeConns++
			tl.hadRealTraffic = true
			tl.lastActivity = time.Now()
			tl.totalConns.Add(1)
		}
		st := tl.live
		tl.mu.Unlock()
		return st, nil
	}

	tl.waking = true
	res := tl.bootstrapRes
	tl.mu.Unlock()

	cfg := tl.getConfig()
	st, err := tl.bringUp(ctx, cfg, res)

	tl.mu.Lock()
	tl.waking = false
	if err != nil {
		tl.lastErr = err.Error()
		tl.wakeCond.Broadcast()
		tl.mu.Unlock()
		return nil, err
	}
	if tl.closed {
		tl.wakeCond.Broadcast()
		tl.mu.Unlock()
		st.Close()
		return nil, net.ErrClosed
	}
	tl.live = st
	tl.lastErr = ""
	tl.startedAt = time.Now()
	if ephemeral {
		tl.ephemeralConns = 1
		tl.hadRealTraffic = false
	} else {
		tl.activeConns = 1
		tl.hadRealTraffic = true
		tl.lastActivity = time.Now()
		tl.totalConns.Add(1)
	}
	tl.wakeCond.Broadcast()
	tl.mu.Unlock()

	if !ephemeral && cfg.LogLevel != "error" && cfg.LogLevel != "warn" {
		tl.hub.Publish("engine", fmt.Sprintf("tunnel %s (:%d) activated on demand", tl.Name, tl.Port), "INFO", true)
	}
	return st, nil
}

// Release decrements the tunnel's reference count and immediately sleeps ephemeral test-only wakes.
func (tl *TunnelListener) Release(ephemeral bool) (sleptNow bool) {
	var toClose *activeStack
	cfg := tl.getConfig()

	tl.mu.Lock()
	if ephemeral {
		if tl.ephemeralConns > 0 {
			tl.ephemeralConns--
		}
		// If woken solely for a health test and no real external client used it, close immediately!
		if cfg.IdleTimeout > 0 && tl.live != nil && !tl.hadRealTraffic && tl.activeConns == 0 && tl.ephemeralConns == 0 {
			toClose = tl.live
			tl.live = nil
		}
	} else {
		if tl.activeConns > 0 {
			tl.activeConns--
		}
		tl.lastActivity = time.Now()
	}
	tl.mu.Unlock()

	if toClose != nil {
		toClose.Close()
		return true
	}
	return false
}

// ReapIfIdle puts the WireGuard stack back to sleep if idle for >= idleTimeout. Returns true if closed.
func (tl *TunnelListener) ReapIfIdle(now time.Time) bool {
	cfg := tl.getConfig()
	if cfg.IdleTimeout <= 0 {
		return false
	}
	var toClose *activeStack
	tl.mu.Lock()
	if tl.live != nil && !tl.waking && tl.activeConns == 0 && tl.ephemeralConns == 0 {
		if !tl.hadRealTraffic || now.Sub(tl.lastActivity) >= cfg.IdleTimeout {
			toClose = tl.live
			tl.live = nil
			tl.hadRealTraffic = false
		}
	}
	tl.mu.Unlock()

	if toClose != nil {
		toClose.Close()
		if cfg.LogLevel != "error" && cfg.LogLevel != "warn" {
			tl.hub.Publish("engine", fmt.Sprintf("tunnel %s (:%d) idle for %s -> standby", tl.Name, tl.Port, cfg.IdleTimeout), "INFO", true)
		}
		return true
	}
	return false
}

// IdleCandidate reports whether the tunnel is currently awake with zero active connections and eligible for LRU sleep.
func (tl *TunnelListener) IdleCandidate() (bool, time.Time) {
	cfg := tl.getConfig()
	if cfg.IdleTimeout <= 0 {
		return false, time.Time{}
	}
	tl.mu.Lock()
	defer tl.mu.Unlock()
	if tl.live != nil && !tl.waking && tl.activeConns == 0 && tl.ephemeralConns == 0 {
		return true, tl.lastActivity
	}
	return false, time.Time{}
}

// ForceSleepIfIdle puts an idle awake tunnel back to standby immediately if it still has zero active connections.
func (tl *TunnelListener) ForceSleepIfIdle() bool {
	var toClose *activeStack
	tl.mu.Lock()
	if tl.live != nil && !tl.waking && tl.activeConns == 0 && tl.ephemeralConns == 0 {
		toClose = tl.live
		tl.live = nil
		tl.hadRealTraffic = false
	}
	tl.mu.Unlock()
	if toClose != nil {
		toClose.Close()
		return true
	}
	return false
}

// InvalidateStack tears down a specific aged WireGuard stack if it failed to pass traffic and has no active streams.
func (tl *TunnelListener) InvalidateStack(bad *activeStack) bool {
	if bad == nil {
		return false
	}
	var toClose *activeStack
	tl.mu.Lock()
	if tl.live == bad && !tl.waking && tl.activeConns == 0 && tl.ephemeralConns == 0 {
		toClose = tl.live
		tl.live = nil
		tl.hadRealTraffic = false
	}
	tl.mu.Unlock()
	if toClose != nil {
		toClose.Close()
		return true
	}
	return false
}

func (tl *TunnelListener) Stop() {
	tl.mu.Lock()
	if tl.closed {
		tl.mu.Unlock()
		return
	}
	tl.closed = true
	toClose := tl.live
	tl.live = nil
	tl.wakeCond.Broadcast()
	tl.mu.Unlock()

	close(tl.acceptStop)
	if tl.listener != nil {
		_ = tl.listener.Close()
		<-tl.acceptStopped
	}
	if toClose != nil {
		toClose.Close()
	}
}

func (tl *TunnelListener) bringUp(ctx context.Context, cfg EngineConfig, bootstrapRes *Resolver) (*activeStack, error) {
	mtu := EffectiveMTU(tl.Conf, cfg.DefaultMTU)
	privHex, err := keyToHex(tl.Conf.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}

	var ipcLines strings.Builder
	ipcLines.WriteString("private_key=")
	ipcLines.WriteString(privHex)
	ipcLines.WriteByte('\n')

	for _, peer := range tl.Conf.Peers {
		pubHex, err := keyToHex(peer.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("invalid peer public key: %w", err)
		}
		var epIP netip.Addr
		if parsed, err := netip.ParseAddr(peer.EndpointHost); err == nil {
			epIP = parsed
		} else {
			rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			addrs, err := bootstrapRes.Resolve(rctx, peer.EndpointHost, "prefer_ipv4")
			cancel()
			if err != nil || len(addrs) == 0 {
				if err == nil {
					err = errors.New("no addresses returned")
				}
				return nil, fmt.Errorf("resolve endpoint %s: %w", peer.EndpointHost, err)
			}
			epIP = addrs[0]
		}
		epAddrPort := netip.AddrPortFrom(epIP, uint16(peer.EndpointPort))

		ipcLines.WriteString("public_key=")
		ipcLines.WriteString(pubHex)
		ipcLines.WriteByte('\n')

		if peer.PresharedKey != nil && *peer.PresharedKey != "" {
			pskHex, err := keyToHex(*peer.PresharedKey)
			if err != nil {
				return nil, fmt.Errorf("invalid preshared key: %w", err)
			}
			ipcLines.WriteString("preshared_key=")
			ipcLines.WriteString(pskHex)
			ipcLines.WriteByte('\n')
		}

		ipcLines.WriteString("endpoint=")
		ipcLines.WriteString(epAddrPort.String())
		ipcLines.WriteByte('\n')

		ka := EffectiveKeepalive(peer, cfg.DefaultKeepalive)
		if ka > 0 {
			ipcLines.WriteString(fmt.Sprintf("persistent_keepalive_interval=%d\n", ka))
		}
		ipcLines.WriteString("replace_allowed_ips=true\n")
		for _, aip := range peer.AllowedIPs {
			ipcLines.WriteString("allowed_ip=")
			ipcLines.WriteString(aip)
			ipcLines.WriteByte('\n')
		}
	}

	nt, err := CreateNetTUN(tl.Conf.Addresses, mtu)
	if err != nil {
		return nil, err
	}

	var bind conn.Bind
	if cfg.UpstreamEnabled && cfg.RelayDial != nil {
		bind = NewRelayBind(cfg.RelayDial)
	} else {
		bind = NewDirectBind()
	}

	wgLog := &device.Logger{
		Verbosef: func(format string, args ...any) {
			if cfg.LogLevel == "debug" || cfg.LogLevel == "trace" {
				tl.hub.Publish(tl.Name, fmt.Sprintf(format, args...), "DEBUG", true)
			}
		},
		Errorf: func(format string, args ...any) {
			if cfg.LogLevel != "error" {
				tl.hub.Publish(tl.Name, fmt.Sprintf(format, args...), "WARN", true)
			}
		},
	}

	dev := device.NewDevice(nt, bind, wgLog)
	if err := dev.IpcSet(ipcLines.String()); err != nil {
		dev.Close()
		_ = bind.Close()
		_ = nt.Close()
		return nil, fmt.Errorf("wireguard ipc config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = bind.Close()
		_ = nt.Close()
		return nil, fmt.Errorf("wireguard up: %w", err)
	}

	dnsServer := TunnelDNSServer(tl.Conf, cfg.TunnelDNSFallback)
	tunnelDial := func(dctx context.Context, network, address string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(network, "tcp") {
			return nt.DialTCP(dctx, ap)
		}
		return nt.DialUDP(ap)
	}

	return &activeStack{
		dev:      dev,
		bind:     bind,
		nt:       nt,
		resolver: NewResolver(dnsServer, "udp", tunnelDial),
		strategy: ResolveStrategy(tl.Conf),
		bornAt:   time.Now(),
	}, nil
}

func (tl *TunnelListener) matchesDirectDomain(host string, domains []string) bool {
	if len(domains) == 0 {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, rule := range domains {
		if strings.HasPrefix(rule, ".") {
			if h == rule[1:] || strings.HasSuffix(h, rule) {
				return true
			}
		} else {
			if h == rule || strings.HasSuffix(h, "."+rule) {
				return true
			}
		}
	}
	return false
}

// DialTarget resolves and connects to host:port through the tunnel (or directly if matched by direct_domains).
func (tl *TunnelListener) DialTarget(ctx context.Context, host string, port int, ephemeral bool) (net.Conn, func(), error) {
	cfg := tl.getConfig()
	if tl.matchesDirectDomain(host, cfg.DirectDomains) && cfg.OuterDial != nil {
		c, err := cfg.OuterDial(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
		return c, func() {}, err
	}

	conn, releaseFn, badStack, stackAge, err := tl.dialTunnelOnce(ctx, host, port, ephemeral)
	if err == nil {
		return conn, releaseFn, nil
	}
	// Self-heal aged warm tunnels whose WireGuard peer session was dropped/evicted upstream.
	if stackAge > 12*time.Second && ctx.Err() == nil && tl.InvalidateStack(badStack) {
		conn2, releaseFn2, _, _, err2 := tl.dialTunnelOnce(ctx, host, port, ephemeral)
		if err2 == nil {
			return conn2, releaseFn2, nil
		}
		return nil, nil, err2
	}
	return nil, nil, err
}

func (tl *TunnelListener) dialTunnelOnce(ctx context.Context, host string, port int, ephemeral bool) (net.Conn, func(), *activeStack, time.Duration, error) {
	st, err := tl.Acquire(ctx, ephemeral)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	age := time.Since(st.bornAt)
	released := false
	releaseFn := func() {
		if !released {
			released = true
			tl.Release(ephemeral)
		}
	}

	rctx, rcancel := context.WithTimeout(ctx, 6*time.Second)
	addrs, err := st.resolver.Resolve(rctx, host, st.strategy)
	rcancel()
	if err != nil {
		releaseFn()
		return nil, nil, st, age, err
	}

	var firstErr error
	for _, ip := range addrs {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := st.nt.DialTCP(dctx, netip.AddrPortFrom(ip, uint16(port)))
		cancel()
		if err == nil {
			return conn, releaseFn, st, age, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	releaseFn()
	if firstErr == nil {
		firstErr = errors.New("no reachable address")
	}
	return nil, nil, st, age, firstErr
}
