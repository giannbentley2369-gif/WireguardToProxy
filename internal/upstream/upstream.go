package upstream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/netstack"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

type Config struct {
	Host     string
	Port     int
	Username string
	Password string
}

func ResolveHost(ctx context.Context, host string) (string, error) {
	host = strings.TrimSpace(host)
	if wgconf.IsIP(host) {
		return host, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err == nil && len(addrs) > 0 {
		return addrs[0].String(), nil
	}
	addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		if err != nil {
			return "", fmt.Errorf("cannot resolve %q: %w", host, err)
		}
		return "", fmt.Errorf("cannot resolve %q", host)
	}
	return addrs[0].String(), nil
}

func socks5Negotiate(conn net.Conn, username, password string) (string, error) {
	var greeting []byte
	if username != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return "", err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return "", err
	}
	if resp[0] != 0x05 {
		return "", errors.New("the server did not answer as a SOCKS5 proxy")
	}
	switch resp[1] {
	case 0xFF:
		return "", errors.New("no acceptable authentication method (does the proxy require credentials?)")
	case 0x02:
		if username == "" {
			return "", errors.New("the proxy requires a username and password")
		}
		if len(username) > 255 || len(password) > 255 {
			return "", errors.New("SOCKS5 credentials exceed 255 bytes")
		}
		auth := make([]byte, 0, 3+len(username)+len(password))
		auth = append(auth, 0x01, byte(len(username)))
		auth = append(auth, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err := conn.Write(auth); err != nil {
			return "", err
		}
		var aresp [2]byte
		if _, err := io.ReadFull(conn, aresp[:]); err != nil {
			return "", err
		}
		if aresp[1] != 0x00 {
			return "", errors.New("username/password rejected by the proxy")
		}
		return "username/password", nil
	case 0x00:
		return "no authentication", nil
	default:
		return "", fmt.Errorf("the proxy selected unsupported method %#x", resp[1])
	}
}

func readSocksAddr(r io.Reader) (string, int, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", 0, err
	}
	if head[1] != 0x00 {
		return "", 0, fmt.Errorf("SOCKS5 request refused (reply code %d)", head[1])
	}
	var host string
	switch head[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", 0, err
		}
		name := make([]byte, lb[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return "", 0, err
		}
		host = string(name)
	default:
		return "", 0, fmt.Errorf("unknown SOCKS5 address type %d", head[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
}

func appendSocksAddr(buf []byte, host string, port int) ([]byte, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			b := addr.As4()
			buf = append(buf, 0x01)
			buf = append(buf, b[:]...)
		} else {
			b := addr.As16()
			buf = append(buf, 0x04)
			buf = append(buf, b[:]...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("host name too long for SOCKS5")
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	buf = append(buf, pb[:]...)
	return buf, nil
}

// DialTCP opens a TCP stream through a SOCKS5 proxy.
func DialTCP(ctx context.Context, cfg Config, targetAddr string) (net.Conn, error) {
	targetHost, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	var targetPort int
	_, _ = fmt.Sscanf(portStr, "%d", &targetPort)

	upHost, err := ResolveHost(ctx, cfg.Host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(upHost, fmt.Sprintf("%d", cfg.Port)))
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	if _, err := socks5Negotiate(conn, cfg.Username, cfg.Password); err != nil {
		_ = conn.Close()
		return nil, err
	}
	req, err := appendSocksAddr([]byte{0x05, 0x01, 0x00}, targetHost, targetPort)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, _, err := readSocksAddr(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// SocksUDPConn wraps a SOCKS5 UDP ASSOCIATE session (TCP control + UDP relay socket) as a net.PacketConn / net.Conn.
type SocksUDPConn struct {
	ctrlConn  net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	defTarget netip.AddrPort
	closeOnce sync.Once
}

func DialUDPAssociate(ctx context.Context, cfg Config) (*SocksUDPConn, error) {
	upHost, err := ResolveHost(ctx, cfg.Host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	ctrl, err := d.DialContext(ctx, "tcp", net.JoinHostPort(upHost, fmt.Sprintf("%d", cfg.Port)))
	if err != nil {
		return nil, err
	}
	_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := socks5Negotiate(ctrl, cfg.Username, cfg.Password); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	// CMD=0x03 (UDP ASSOCIATE) with 0.0.0.0:0
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	relayHost, relayPort, err := readSocksAddr(ctrl)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("UDP ASSOCIATE: %w", err)
	}
	_ = ctrl.SetDeadline(time.Time{})

	if relayHost == "0.0.0.0" || relayHost == "::" || relayHost == "" {
		relayHost = upHost
	}
	relayIP := net.ParseIP(relayHost)
	if relayIP == nil {
		resolved, err := ResolveHost(ctx, relayHost)
		if err != nil {
			_ = ctrl.Close()
			return nil, err
		}
		relayIP = net.ParseIP(resolved)
	}
	network := "udp4"
	if relayIP.To4() == nil {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, nil)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	s := &SocksUDPConn{
		ctrlConn:  ctrl,
		udpConn:   udpConn,
		relayAddr: &net.UDPAddr{IP: relayIP, Port: relayPort},
	}
	// Close UDP if the control TCP connection drops.
	go func() {
		var buf [16]byte
		_, _ = ctrl.Read(buf[:])
		_ = s.Close()
	}()
	return s, nil
}

func (s *SocksUDPConn) WriteToAddrPort(payload []byte, dst netip.AddrPort) (int, error) {
	pkt := make([]byte, 0, 22+len(payload))
	pkt = append(pkt, 0x00, 0x00, 0x00) // RSV, FRAG=0
	if dst.Addr().Is4() {
		ip4 := dst.Addr().As4()
		pkt = append(pkt, 0x01)
		pkt = append(pkt, ip4[:]...)
	} else {
		ip6 := dst.Addr().As16()
		pkt = append(pkt, 0x04)
		pkt = append(pkt, ip6[:]...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], dst.Port())
	pkt = append(pkt, pb[:]...)
	pkt = append(pkt, payload...)
	if _, err := s.udpConn.WriteToUDP(pkt, s.relayAddr); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (s *SocksUDPConn) ReadFromAddrPort(buf []byte) (int, netip.AddrPort, error) {
	tmp := make([]byte, len(buf)+300)
	n, _, err := s.udpConn.ReadFromUDP(tmp)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if n < 10 || tmp[2] != 0x00 { // fragmented UDP unsupported
		return 0, netip.AddrPort{}, errors.New("invalid SOCKS5 UDP relay packet")
	}
	var addr netip.Addr
	off := 4
	switch tmp[3] {
	case 0x01:
		if n < 10 {
			return 0, netip.AddrPort{}, errors.New("short IPv4 UDP relay header")
		}
		var b [4]byte
		copy(b[:], tmp[4:8])
		addr = netip.AddrFrom4(b)
		off = 8
	case 0x04:
		if n < 22 {
			return 0, netip.AddrPort{}, errors.New("short IPv6 UDP relay header")
		}
		var b [16]byte
		copy(b[:], tmp[4:20])
		addr = netip.AddrFrom16(b)
		off = 20
	case 0x03:
		l := int(tmp[4])
		if n < 5+l+2 {
			return 0, netip.AddrPort{}, errors.New("short domain UDP relay header")
		}
		off = 5 + l
	default:
		return 0, netip.AddrPort{}, errors.New("unknown address type in UDP relay")
	}
	port := binary.BigEndian.Uint16(tmp[off : off+2])
	off += 2
	copied := copy(buf, tmp[off:n])
	return copied, netip.AddrPortFrom(addr, port), nil
}

// Connected net.Conn helpers (for single-destination DNS UDP exchange via upstream)
func (s *SocksUDPConn) SetDefaultTarget(ap netip.AddrPort) { s.defTarget = ap }
func (s *SocksUDPConn) Read(b []byte) (int, error) {
	n, _, err := s.ReadFromAddrPort(b)
	return n, err
}
func (s *SocksUDPConn) Write(b []byte) (int, error) {
	return s.WriteToAddrPort(b, s.defTarget)
}
func (s *SocksUDPConn) LocalAddr() net.Addr                { return s.udpConn.LocalAddr() }
func (s *SocksUDPConn) RemoteAddr() net.Addr               { return s.relayAddr }
func (s *SocksUDPConn) SetDeadline(t time.Time) error      { return s.udpConn.SetDeadline(t) }
func (s *SocksUDPConn) SetReadDeadline(t time.Time) error  { return s.udpConn.SetReadDeadline(t) }
func (s *SocksUDPConn) SetWriteDeadline(t time.Time) error { return s.udpConn.SetWriteDeadline(t) }
func (s *SocksUDPConn) Close() error {
	var err error
	s.closeOnce.Do(func() {
		_ = s.ctrlConn.Close()
		err = s.udpConn.Close()
	})
	return err
}

// DialConnectedUDP returns a net.Conn sending UDP datagrams to host:port via SOCKS5 UDP ASSOCIATE.
func DialConnectedUDP(ctx context.Context, cfg Config, targetAddr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(targetAddr)
	if err != nil {
		return nil, err
	}
	sc, err := DialUDPAssociate(ctx, cfg)
	if err != nil {
		return nil, err
	}
	sc.SetDefaultTarget(ap)
	return sc, nil
}

type Step struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type Monitor struct {
	store       *settings.Store
	intervalOK  time.Duration
	intervalBad time.Duration
	onReachable func()

	mu        sync.Mutex
	state     string // unknown | disabled | reachable | unreachable
	address   *string
	errStr    *string
	checkedAt *string
	wake      chan struct{}
}

func NewMonitor(store *settings.Store, onReachable func()) *Monitor {
	return &Monitor{
		store:       store,
		intervalOK:  60 * time.Second,
		intervalBad: 5 * time.Second,
		onReachable: onReachable,
		state:       "unknown",
		wake:        make(chan struct{}, 1),
	}
}

func (m *Monitor) Poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Monitor) Snapshot() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{
		"state":      m.state,
		"address":    m.address,
		"error":      m.errStr,
		"checked_at": m.checkedAt,
	}
}

func (m *Monitor) Probe(ctx context.Context) bool {
	s := m.store.Load()
	now := db.UTCNowISO()

	if !s.UpstreamEnabled() {
		m.mu.Lock()
		m.state = "disabled"
		m.address = nil
		m.errStr = nil
		m.checkedAt = &now
		m.mu.Unlock()
		return true
	}

	addrText := fmt.Sprintf("%s:%d", s.UpstreamHost, s.UpstreamPort)
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	host, err := ResolveHost(pctx, s.UpstreamHost)
	if err == nil {
		var d net.Dialer
		var conn net.Conn
		conn, err = d.DialContext(pctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", s.UpstreamPort)))
		if err == nil {
			_ = conn.Close()
		}
	}

	m.mu.Lock()
	prev := m.state
	m.address = &addrText
	m.checkedAt = &now
	if err != nil {
		msg := err.Error()
		m.state = "unreachable"
		m.errStr = &msg
		m.mu.Unlock()
		return false
	}
	m.state = "reachable"
	m.errStr = nil
	cb := m.onReachable
	m.mu.Unlock()

	if prev != "reachable" && cb != nil {
		cb()
	}
	return true
}

func (m *Monitor) Run(ctx context.Context) {
	for {
		ok := m.Probe(ctx)
		wait := m.intervalBad
		if ok {
			wait = m.intervalOK
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-time.After(wait):
		}
	}
}

func (m *Monitor) Diagnose(ctx context.Context) map[string]any {
	s := m.store.Load()
	var steps []Step
	add := func(name string, ok bool, detail string) {
		steps = append(steps, Step{Name: name, OK: ok, Detail: detail})
	}

	if !s.UpstreamEnabled() {
		add("Upstream", true, "No upstream configured: tunnels use direct userspace UDP (host routing table)")
		return map[string]any{"ok": true, "steps": steps}
	}

	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	host, err := ResolveHost(dctx, s.UpstreamHost)
	if err != nil {
		add("Resolve host", false, err.Error())
		return map[string]any{"ok": false, "steps": steps}
	}
	if host != s.UpstreamHost {
		add("Resolve host", true, fmt.Sprintf("%s -> %s", s.UpstreamHost, host))
	}

	var d net.Dialer
	tctx, tcancel := context.WithTimeout(dctx, 5*time.Second)
	conn, err := d.DialContext(tctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", s.UpstreamPort)))
	tcancel()
	if err != nil {
		add("TCP connect", false, fmt.Sprintf("%s:%d: %v", host, s.UpstreamPort, err))
		return map[string]any{"ok": false, "steps": steps}
	}
	defer conn.Close()
	add("TCP connect", true, fmt.Sprintf("%s:%d accepts connections", host, s.UpstreamPort))

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	method, err := socks5Negotiate(conn, s.UpstreamUsername, s.UpstreamPassword)
	if err != nil {
		add("SOCKS5 handshake", false, err.Error())
		return map[string]any{"ok": false, "steps": steps}
	}
	add("SOCKS5 handshake", true, fmt.Sprintf("accepted (%s)", method))

	upCfg := Config{Host: host, Port: s.UpstreamPort, Username: s.UpstreamUsername, Password: s.UpstreamPassword}
	exitIP, err := fetchTraceExitIP(dctx, upCfg)
	if err != nil {
		add("TCP through upstream", false, err.Error())
	} else {
		add("TCP through upstream", true, fmt.Sprintf("works; outer exit IP is %s", exitIP))
	}

	// Test UDP through upstream via DNS query
	var qidBytes [2]byte
	_, _ = rand.Read(qidBytes[:])
	qid := binary.BigEndian.Uint16(qidBytes[:])
	dnsPkt, _ := netstack.BuildDNSQuery("example.com", qid, 1)

	started := time.Now()
	uConn, err := DialConnectedUDP(dctx, upCfg, net.JoinHostPort(s.BootstrapDNS, "53"))
	if err != nil {
		add("UDP through upstream", false, fmt.Sprintf("%v. WireGuard cannot work without UDP support.", err))
	} else {
		defer uConn.Close()
		_ = uConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := uConn.Write(dnsPkt); err != nil {
			add("UDP through upstream", false, fmt.Sprintf("%v. WireGuard cannot work without UDP support.", err))
		} else {
			ans := make([]byte, 2048)
			n, err := uConn.Read(ans)
			if err != nil || n < 2 || binary.BigEndian.Uint16(ans[:2]) != qid {
				add("UDP through upstream", false, fmt.Sprintf("%v. WireGuard cannot work without UDP support.", err))
			} else {
				ms := time.Since(started).Milliseconds()
				add("UDP through upstream", true, fmt.Sprintf("DNS reply from %s in %d ms (WireGuard needs UDP)", s.BootstrapDNS, ms))
			}
		}
	}

	allOK := true
	for _, st := range steps {
		if !st.OK {
			allOK = false
			break
		}
	}
	return map[string]any{"ok": allOK, "steps": steps}
}

func fetchTraceExitIP(ctx context.Context, cfg Config) (string, error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return DialTCP(ctx, cfg, addr)
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(line[3:]), nil
		}
	}
	return "", errors.New("unexpected response from 1.1.1.1/cdn-cgi/trace")
}
