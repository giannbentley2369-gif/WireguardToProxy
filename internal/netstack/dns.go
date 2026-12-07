package netstack

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type dnsCacheEntry struct {
	addrs      []netip.Addr
	expires    time.Time
	staleUntil time.Time
}

type dnsInflightCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

type globalDNSStore struct {
	mu         sync.RWMutex
	entries    map[string]dnsCacheEntry
	maxEntries int

	flightMu   sync.Mutex
	inflight   map[string]*dnsInflightCall
	refreshing map[string]struct{}
}

var sharedDNS = &globalDNSStore{
	entries:    make(map[string]dnsCacheEntry, 256),
	maxEntries: 4096,
	inflight:   make(map[string]*dnsInflightCall),
	refreshing: make(map[string]struct{}),
}

const (
	dnsMinFreshTTL = 30 * time.Second
	dnsMaxFreshTTL = 30 * time.Minute
	dnsStaleGrace  = 30 * time.Minute
)

var resolverSeq atomic.Uint64

type Resolver struct {
	id       uint64
	server   string // IP:53
	scope    string // "public|proto|ip:53" or "local-<id>|proto|ip:53"
	protocol string // "udp" | "tcp"
	dial     DialFunc
}

func isPublicGlobalResolverIP(serverIP string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(serverIP))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}

func NewResolver(serverIP, protocol string, dial DialFunc) *Resolver {
	if protocol != "tcp" {
		protocol = "udp"
	}
	id := resolverSeq.Add(1)
	srv := net.JoinHostPort(serverIP, "53")
	var scope string
	if isPublicGlobalResolverIP(serverIP) {
		scope = "public|" + protocol + "|" + srv
	} else {
		scope = fmt.Sprintf("local-%d|%s|%s", id, protocol, srv)
	}
	return &Resolver{
		id:       id,
		server:   srv,
		scope:    scope,
		protocol: protocol,
		dial:     dial,
	}
}

func cloneAddrs(in []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, len(in))
	copy(out, in)
	return out
}

func (g *globalDNSStore) get(key string, now time.Time) (addrs []netip.Addr, fresh bool, staleHit bool) {
	g.mu.RLock()
	ent, ok := g.entries[key]
	g.mu.RUnlock()
	if !ok {
		return nil, false, false
	}
	if now.Before(ent.expires) {
		return cloneAddrs(ent.addrs), true, false
	}
	if now.Before(ent.staleUntil) {
		return cloneAddrs(ent.addrs), false, true
	}
	return nil, false, false
}

func (g *globalDNSStore) put(key string, addrs []netip.Addr, ttlSec uint32, now time.Time) {
	freshDur := time.Duration(ttlSec) * time.Second
	if freshDur < dnsMinFreshTTL {
		freshDur = dnsMinFreshTTL
	} else if freshDur > dnsMaxFreshTTL {
		freshDur = dnsMaxFreshTTL
	}
	copied := cloneAddrs(addrs)
	ent := dnsCacheEntry{
		addrs:      copied,
		expires:    now.Add(freshDur),
		staleUntil: now.Add(freshDur + dnsStaleGrace),
	}

	g.mu.Lock()
	if _, exists := g.entries[key]; !exists && len(g.entries) >= g.maxEntries {
		for k, v := range g.entries {
			if !now.Before(v.staleUntil) {
				delete(g.entries, k)
			}
		}
		if len(g.entries) >= g.maxEntries {
			evicted := 0
			for k := range g.entries {
				delete(g.entries, k)
				evicted++
				if evicted >= 64 {
					break
				}
			}
		}
	}
	g.entries[key] = ent
	g.mu.Unlock()
}

// Strategy: "ipv4_only", "ipv6_only", "prefer_ipv4"
func (r *Resolver) Resolve(ctx context.Context, host, strategy string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return filterByStrategy([]netip.Addr{addr}, strategy)
	}
	cacheKey := r.scope + "|" + strategy + "|" + host
	now := time.Now()

	if addrs, fresh, staleHit := sharedDNS.get(cacheKey, now); fresh {
		return addrs, nil
	} else if staleHit {
		r.triggerBackgroundRefresh(cacheKey, host, strategy)
		return addrs, nil
	}

	// Singleflight deduplication so concurrent connections to the same cold domain share 1 query.
	sharedDNS.flightMu.Lock()
	if call, ok := sharedDNS.inflight[cacheKey]; ok {
		sharedDNS.flightMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return cloneAddrs(call.addrs), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &dnsInflightCall{done: make(chan struct{})}
	sharedDNS.inflight[cacheKey] = call
	sharedDNS.flightMu.Unlock()

	collected, minTTL, err := r.lookupUncached(ctx, host, strategy)
	if err == nil && len(collected) > 0 {
		sharedDNS.put(cacheKey, collected, minTTL, time.Now())
	}

	call.addrs = collected
	call.err = err
	close(call.done)

	sharedDNS.flightMu.Lock()
	delete(sharedDNS.inflight, cacheKey)
	sharedDNS.flightMu.Unlock()

	if err != nil {
		return nil, err
	}
	return cloneAddrs(collected), nil
}

func (r *Resolver) triggerBackgroundRefresh(cacheKey, host, strategy string) {
	sharedDNS.flightMu.Lock()
	if _, busy := sharedDNS.refreshing[cacheKey]; busy {
		sharedDNS.flightMu.Unlock()
		return
	}
	if _, busy := sharedDNS.inflight[cacheKey]; busy {
		sharedDNS.flightMu.Unlock()
		return
	}
	sharedDNS.refreshing[cacheKey] = struct{}{}
	sharedDNS.flightMu.Unlock()

	go func() {
		defer func() {
			sharedDNS.flightMu.Lock()
			delete(sharedDNS.refreshing, cacheKey)
			sharedDNS.flightMu.Unlock()
		}()
		rctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		collected, minTTL, err := r.lookupUncached(rctx, host, strategy)
		if err == nil && len(collected) > 0 {
			sharedDNS.put(cacheKey, collected, minTTL, time.Now())
		}
	}()
}

func (r *Resolver) lookupUncached(ctx context.Context, host, strategy string) ([]netip.Addr, uint32, error) {
	var qtypes []uint16
	switch strategy {
	case "ipv6_only":
		qtypes = []uint16{28} // AAAA
	case "prefer_ipv4":
		qtypes = []uint16{1, 28} // A then AAAA
	default:
		qtypes = []uint16{1} // A only
	}

	var collected []netip.Addr
	minTTL := uint32(300)
	var lastErr error

	for _, qt := range qtypes {
		addrs, ttl, err := r.queryOne(ctx, host, qt)
		if err != nil {
			lastErr = err
			continue
		}
		if len(addrs) > 0 {
			collected = append(collected, addrs...)
			if ttl < minTTL {
				minTTL = ttl
			}
			// For prefer_ipv4, if we already got A records, no need to wait on AAAA.
			if strategy == "prefer_ipv4" && qt == 1 {
				break
			}
		}
	}

	if len(collected) == 0 {
		if lastErr != nil {
			return nil, 0, lastErr
		}
		return nil, 0, fmt.Errorf("dns: no %s records found for %s", strategy, host)
	}
	return collected, minTTL, nil
}

func filterByStrategy(addrs []netip.Addr, strategy string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, a := range addrs {
		switch strategy {
		case "ipv6_only":
			if a.Is6() {
				out = append(out, a)
			}
		case "prefer_ipv4":
			out = append(out, a)
		default:
			if a.Is4() {
				out = append(out, a)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("address family rejected by tunnel strategy (%s)", strategy)
	}
	return out, nil
}

func (r *Resolver) queryOne(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	pkt, err := BuildDNSQuery(name, txID, qtype)
	if err != nil {
		return nil, 0, err
	}

	if r.protocol == "udp" {
		resp, truncated, err := r.exchangeUDP(ctx, pkt, txID)
		if err == nil && !truncated {
			return parseDNSAnswers(resp, txID, qtype)
		}
		if err != nil && !truncated {
			return nil, 0, err
		}
	}
	resp, err := r.exchangeTCP(ctx, pkt)
	if err != nil {
		return nil, 0, err
	}
	return parseDNSAnswers(resp, txID, qtype)
}

func (r *Resolver) exchangeUDP(ctx context.Context, pkt []byte, txID uint16) ([]byte, bool, error) {
	conn, err := r.dial(ctx, "udp", r.server)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(4 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(pkt); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		if n < 12 {
			continue
		}
		if binary.BigEndian.Uint16(buf[:2]) != txID {
			continue
		}
		flags := binary.BigEndian.Uint16(buf[2:4])
		truncated := (flags & 0x0200) != 0
		return buf[:n], truncated, nil
	}
}

func (r *Resolver) exchangeTCP(ctx context.Context, pkt []byte) ([]byte, error) {
	conn, err := r.dial(ctx, "tcp", r.server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(4 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, errors.New("dns: invalid TCP response length")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func BuildDNSQuery(name string, txID uint16, qtype uint16) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return nil, errors.New("dns: empty domain")
	}
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dns: invalid label in %q", name)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // root
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf = append(buf, tail[:]...)
	return buf, nil
}

func skipDNSName(msg []byte, offset int) (int, error) {
	jumps := 0
	for {
		if offset >= len(msg) {
			return 0, errors.New("dns: name out of bounds")
		}
		b := msg[offset]
		if b == 0 {
			return offset + 1, nil
		}
		if (b & 0xC0) == 0xC0 {
			if offset+1 >= len(msg) {
				return 0, errors.New("dns: truncated pointer")
			}
			return offset + 2, nil
		}
		if (b & 0xC0) != 0 {
			return 0, errors.New("dns: invalid label compression")
		}
		offset += 1 + int(b)
		jumps++
		if jumps > 128 {
			return 0, errors.New("dns: name too long")
		}
	}
}

func parseDNSAnswers(msg []byte, txID uint16, wantType uint16) ([]netip.Addr, uint32, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("dns: short packet")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != txID {
		return nil, 0, errors.New("dns: transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := flags & 0x000F
	if rcode != 0 && rcode != 3 { // 3 = NXDOMAIN (just empty)
		return nil, 0, fmt.Errorf("dns: server returned rcode %d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	var err error
	for i := 0; i < qdCount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+4 > len(msg) {
			return nil, 0, errors.New("dns: truncated question")
		}
		off += 4
	}

	var out []netip.Addr
	minTTL := uint32(300)
	for i := 0; i < anCount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+10 > len(msg) {
			return nil, 0, errors.New("dns: truncated resource record")
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			return nil, 0, errors.New("dns: truncated rdata")
		}
		rdata := msg[off : off+rdLen]
		off += rdLen

		if rrType == wantType {
			if rrType == 1 && rdLen == 4 {
				var b [4]byte
				copy(b[:], rdata)
				out = append(out, netip.AddrFrom4(b))
				if ttl < minTTL {
					minTTL = ttl
				}
			} else if rrType == 28 && rdLen == 16 {
				var b [16]byte
				copy(b[:], rdata)
				out = append(out, netip.AddrFrom16(b))
				if ttl < minTTL {
					minTTL = ttl
				}
			}
		}
	}
	return out, minTTL, nil
}
