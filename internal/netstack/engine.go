package netstack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/logs"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/ports"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

type UpstreamBridge struct {
	Probe     func(ctx context.Context) bool
	Resolve   func(ctx context.Context, host string) (string, error)
	DialTCP   func(ctx context.Context, host string, port int, user, pass, target string) (net.Conn, error)
	DialUDP   func(ctx context.Context, host string, port int, user, pass, target string) (net.Conn, error)
	DialRelay func(ctx context.Context, host string, port int, user, pass string) (UDPPacketRelay, error)
}

type Engine struct {
	cfg    config.AppConfig
	db     *db.Database
	store  *settings.Store
	hub    *logs.Hub
	bridge UpstreamBridge

	mu              sync.Mutex
	state           string
	message         string
	listeners       map[int64]*TunnelListener
	appliedTunSig   string
	appliedMemLimit string
	restartAll      bool

	wake   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
}

func NewEngine(cfg config.AppConfig, database *db.Database, store *settings.Store, hub *logs.Hub, bridge UpstreamBridge) *Engine {
	return &Engine{
		cfg:       cfg,
		db:        database,
		store:     store,
		hub:       hub,
		bridge:    bridge,
		state:     "stopped",
		message:   "Stopped",
		listeners: make(map[int64]*TunnelListener),
		wake:      make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

func (e *Engine) Start() {
	_ = e.db.ClearEngineErrors()
	e.mu.Lock()
	e.state = "starting"
	e.message = "Starting"
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.done = make(chan struct{})
	e.mu.Unlock()

	go e.runLoop(ctx)
}

func (e *Engine) Shutdown() {
	e.mu.Lock()
	cancel := e.cancel
	done := e.done
	e.state = "stopping"
	e.message = "Stopping"
	e.mu.Unlock()

	if cancel != nil {
		cancel()
		<-done
	}
	e.stopAllListeners()
	e.mu.Lock()
	e.state = "stopped"
	e.message = "Stopped"
	e.mu.Unlock()
	e.hub.Infof("engine stopped")
}

func (e *Engine) RequestApply(restartAll bool) {
	if restartAll {
		e.mu.Lock()
		e.restartAll = true
		e.mu.Unlock()
	}
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *Engine) State() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *Engine) RunningPorts() map[int]struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[int]struct{}, len(e.listeners))
	for _, tl := range e.listeners {
		out[tl.Port] = struct{}{}
	}
	return out
}

func (e *Engine) ProxyStates() map[int64]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[int64]string, len(e.listeners))
	for id, tl := range e.listeners {
		out[id] = tl.RuntimeState()
	}
	return out
}

func (e *Engine) Snapshot() map[string]any {
	e.mu.Lock()
	state := e.state
	msg := e.message
	list := make([]*TunnelListener, 0, len(e.listeners))
	for _, tl := range e.listeners {
		list = append(list, tl)
	}
	e.mu.Unlock()

	sort.Slice(list, func(i, j int) bool { return list[i].Port < list[j].Port })

	var portNums []int
	var activeNames []string
	var allNames []string
	awake := 0
	var lastErr string
	for _, tl := range list {
		portNums = append(portNums, tl.Port)
		allNames = append(allNames, tl.Name)
		if tl.IsAwake() {
			awake++
			activeNames = append(activeNames, tl.Name)
		}
		if lastErr == "" && tl.LastError() != "" {
			lastErr = tl.Name + ": " + tl.LastError()
		}
	}

	shards := []map[string]any{}
	if len(list) > 0 {
		namesDesc := activeNames
		if len(namesDesc) == 0 {
			namesDesc = allNames
		}
		shards = append(shards, map[string]any{
			"index":      0,
			"state":      "running",
			"pid":        os.Getpid(),
			"tunnels":    len(list),
			"awake":      awake,
			"standby":    len(list) - awake,
			"names":      namesDesc,
			"ports":      portNums,
			"started_at": nil,
			"last_error": emptyToNil(lastErr),
			"failures":   0,
			"retry_in":   nil,
		})
	}

	totalReady := len(list)
	runningShards := 0
	if totalReady > 0 && state == "running" {
		runningShards = 1
	}

	return map[string]any{
		"state":           state,
		"message":         msg,
		"binary":          "in-process",
		"version":         "wireguard-go + gVisor (on-demand)",
		"shards":          shards,
		"running_shards":  runningShards,
		"total_shards":    len(shards),
		"running_tunnels": totalReady,
		"awake_tunnels":   awake,
		"standby_tunnels": totalReady - awake,
	}
}

func emptyToNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (e *Engine) runLoop(ctx context.Context) {
	defer close(e.done)
	reapTicker := time.NewTicker(5 * time.Second)
	defer reapTicker.Stop()

	for {
		e.reconcile(ctx)

		select {
		case <-ctx.Done():
			return
		case <-e.wake:
			// tiny debounce to coalesce rapid edits
			select {
			case <-ctx.Done():
				return
			case <-time.After(80 * time.Millisecond):
			}
		case now := <-reapTicker.C:
			e.reapIdle(now)
			if e.State() == "waiting_upstream" || e.State() == "error" {
				continue
			}
		}
	}
}

const maxIdleAwakeTunnels = 20

func (e *Engine) reapIdle(now time.Time) {
	e.mu.Lock()
	list := make([]*TunnelListener, 0, len(e.listeners))
	for _, tl := range e.listeners {
		list = append(list, tl)
	}
	e.mu.Unlock()

	type idleItem struct {
		tl   *TunnelListener
		last time.Time
	}
	var warmIdle []idleItem
	for _, tl := range list {
		_ = tl.ReapIfIdle(now)
		if ok, last := tl.IdleCandidate(); ok {
			warmIdle = append(warmIdle, idleItem{tl: tl, last: last})
		}
	}

	// Keep up to maxIdleAwakeTunnels most-recently-used idle tunnels warm; put older bulk-woken idle tunnels to sleep
	// so provider concurrent-session caps are never exceeded after bulk proxy tests.
	if len(warmIdle) > maxIdleAwakeTunnels {
		sort.Slice(warmIdle, func(i, j int) bool {
			return warmIdle[i].last.Before(warmIdle[j].last)
		})
		excess := len(warmIdle) - maxIdleAwakeTunnels
		for i := 0; i < excess; i++ {
			_ = warmIdle[i].tl.ForceSleepIfIdle()
		}
	}
	e.refreshSummary()
}

func (e *Engine) stopAllListeners() {
	e.mu.Lock()
	all := make([]*TunnelListener, 0, len(e.listeners))
	for id, tl := range e.listeners {
		all = append(all, tl)
		delete(e.listeners, id)
	}
	e.mu.Unlock()

	var wg sync.WaitGroup
	for _, tl := range all {
		wg.Add(1)
		go func(t *TunnelListener) {
			defer wg.Done()
			t.Stop()
		}(tl)
	}
	wg.Wait()
	runtime.GC()
	debug.FreeOSMemory()
}

func hashConf(name string, port int, text string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", name, port, text)))
	return hex.EncodeToString(sum[:16])
}

func (e *Engine) buildEngineConfig(ctx context.Context, s settings.Settings) (EngineConfig, *Resolver, string, error) {
	var directList []string
	seen := make(map[string]struct{})
	for _, d := range e.cfg.DirectDomains {
		if d != "" {
			seen[d] = struct{}{}
			directList = append(directList, d)
		}
	}
	for _, raw := range strings.Split(s.DirectDomains, ",") {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d != "" {
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				directList = append(directList, d)
			}
		}
	}

	ec := EngineConfig{
		ListenHost:           e.cfg.ListenHost,
		ProxyUsername:        s.ProxyUsername,
		ProxyPassword:        s.ProxyPassword,
		BootstrapDNS:         s.BootstrapDNS,
		BootstrapDNSProtocol: s.BootstrapDNSProtocol,
		TunnelDNSFallback:    s.TunnelDNSFallback,
		DefaultMTU:           s.DefaultMTU,
		DefaultKeepalive:     s.DefaultKeepalive,
		LogLevel:             s.LogLevel,
		IdleTimeout:          time.Duration(s.IdleTimeout) * time.Second,
		DirectDomains:        directList,
		UpstreamEnabled:      s.UpstreamEnabled(),
	}

	if s.UpstreamEnabled() {
		resolvedHost, err := e.bridge.Resolve(ctx, s.UpstreamHost)
		if err != nil {
			return ec, nil, "", err
		}
		upPort := s.UpstreamPort
		upUser := s.UpstreamUsername
		upPass := s.UpstreamPassword
		ec.RelayDial = func(rctx context.Context) (UDPPacketRelay, error) {
			return e.bridge.DialRelay(rctx, resolvedHost, upPort, upUser, upPass)
		}
		ec.OuterDial = func(dctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				return e.bridge.DialUDP(dctx, resolvedHost, upPort, upUser, upPass, address)
			}
			return e.bridge.DialTCP(dctx, resolvedHost, upPort, upUser, upPass, address)
		}
	} else {
		ec.OuterDial = func(dctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, network, address)
		}
	}

	bootstrapRes := NewResolver(s.BootstrapDNS, s.BootstrapDNSProtocol, ec.OuterDial)
	tunSig := fmt.Sprintf(
		"up=%s:%d:%s:%s|bdns=%s/%s|tdns=%s|mtu=%d|ka=%d|idle=%d",
		s.UpstreamHost, s.UpstreamPort, s.UpstreamUsername, s.UpstreamPassword,
		s.BootstrapDNS, s.BootstrapDNSProtocol, s.TunnelDNSFallback,
		s.DefaultMTU, s.DefaultKeepalive, int(ec.IdleTimeout.Seconds()),
	)
	return ec, bootstrapRes, tunSig, nil
}

func (e *Engine) reconcile(ctx context.Context) {
	s := e.store.Load()

	// Apply Go runtime soft memory limit if configured
	e.mu.Lock()
	prevMem := e.appliedMemLimit
	restartAll := e.restartAll
	e.restartAll = false
	e.mu.Unlock()

	if s.GoMemLimit != prevMem {
		if limitBytes, ok := settings.ParseGoMemLimitBytes(s.GoMemLimit); ok {
			debug.SetMemoryLimit(limitBytes)
		} else {
			debug.SetMemoryLimit(1 << 62)
		}
		e.mu.Lock()
		e.appliedMemLimit = s.GoMemLimit
		e.mu.Unlock()
	}

	if restartAll {
		e.hub.Infof("restarting all tunnel listeners")
		e.stopAllListeners()
	}

	rows, err := e.db.ListProxies()
	if err != nil {
		e.setState("error", fmt.Sprintf("Database error: %v", err))
		return
	}

	activeRows := make(map[int64]db.ProxyRow)
	for _, r := range rows {
		if r.Active() {
			activeRows[r.ID] = r
		}
	}

	// Stop listeners for proxies no longer active
	e.mu.Lock()
	var toStop []*TunnelListener
	for id, tl := range e.listeners {
		r, keep := activeRows[id]
		if !keep || tl.Port != r.Port || tl.ConfHash != hashConf(r.Name, r.Port, r.ConfText) {
			toStop = append(toStop, tl)
			delete(e.listeners, id)
		}
	}
	cold := len(e.listeners) == 0
	e.mu.Unlock()

	for _, tl := range toStop {
		tl.Stop()
	}

	if len(activeRows) == 0 {
		e.setState("idle", "No enabled proxies")
		return
	}

	if cold && s.UpstreamEnabled() && e.bridge.Probe != nil {
		if !e.bridge.Probe(ctx) {
			e.setState("waiting_upstream", fmt.Sprintf("Waiting for the upstream proxy %s:%d before starting tunnels", s.UpstreamHost, s.UpstreamPort))
			return
		}
	}

	ec, bootstrapRes, tunSig, err := e.buildEngineConfig(ctx, s)
	if err != nil {
		e.setState("error", fmt.Sprintf("Cannot resolve the upstream host %q: %v", s.UpstreamHost, err))
		return
	}

	e.mu.Lock()
	resetStacks := e.appliedTunSig != "" && e.appliedTunSig != tunSig
	e.appliedTunSig = tunSig
	existing := make([]*TunnelListener, 0, len(e.listeners))
	for _, tl := range e.listeners {
		existing = append(existing, tl)
	}
	e.mu.Unlock()

	for _, tl := range existing {
		tl.UpdateEngineConfig(ec, bootstrapRes, resetStacks)
	}

	alloc, allocErr := ports.NewAllocator(
		s.PortRangeStart,
		s.PortRangeEnd,
		ports.ReservedPorts(e.cfg.WebUIPort, s.UpstreamHost, s.UpstreamPort),
		ports.PortProbe(e.cfg.ListenHost),
	)

	// Start any newly added/updated proxies
	ids := make([]int64, 0, len(activeRows))
	for id := range activeRows {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return activeRows[ids[i]].Port < activeRows[ids[j]].Port })

	for _, id := range ids {
		select {
		case <-ctx.Done():
			return
		default:
		}
		e.mu.Lock()
		_, already := e.listeners[id]
		e.mu.Unlock()
		if already {
			continue
		}

		row := activeRows[id]
		conf, err := wgconf.ParseWireGuardConf(row.ConfText)
		if err != nil {
			e.quarantine(row, fmt.Sprintf("invalid configuration: %v", err))
			continue
		}

		port := row.Port
		if allocErr == nil {
			if _, reserved := alloc.Reserved[port]; reserved || !alloc.Probe(port) {
				used, _ := e.db.UsedPorts()
				for p := range e.RunningPorts() {
					used[p] = struct{}{}
				}
				newPort, perr := alloc.Allocate(used)
				if perr != nil {
					e.quarantine(row, perr.Error())
					continue
				}
				notice := fmt.Sprintf("Port %d was unavailable; moved to %d", port, newPort)
				_ = e.db.UpdateProxy(row.ID, map[string]any{"port": newPort, "notice": notice})
				e.hub.Warnf("%s: %s", row.Name, notice)
				port = newPort
			}
		}

		shardZero := 0
		if row.Shard == nil || *row.Shard != 0 {
			_ = e.db.UpdateProxy(row.ID, map[string]any{"shard": shardZero})
		}

		tl := NewTunnelListener(row.ID, row.Name, port, conf, hashConf(row.Name, port, row.ConfText), ec, bootstrapRes, e.hub)
		if err := tl.StartListener(); err != nil {
			e.quarantine(row, fmt.Sprintf("cannot bind port %d: %v", port, err))
			continue
		}

		e.mu.Lock()
		e.listeners[row.ID] = tl
		e.mu.Unlock()
	}

	e.refreshSummary()
}

func (e *Engine) quarantine(row db.ProxyRow, reason string) {
	e.hub.Errorf("quarantining %s: %s", row.Name, reason)
	_ = e.db.UpdateProxy(row.ID, map[string]any{"engine_error": reason})
}

func (e *Engine) setState(state, msg string) {
	e.mu.Lock()
	e.state = state
	e.message = msg
	e.mu.Unlock()
}

func (e *Engine) refreshSummary() {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := len(e.listeners)
	if total == 0 {
		e.state = "idle"
		e.message = "No enabled proxies"
		return
	}
	awake := 0
	for _, tl := range e.listeners {
		if tl.IsAwake() {
			awake++
		}
	}
	e.state = "running"
	e.message = fmt.Sprintf("%d active / %d ready (on-demand)", awake, total)
}
