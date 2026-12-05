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
	"time"
)

type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type dnsCacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type Resolver struct {
	server   string // IP:53
	protocol string // "udp" | "tcp"
	dial     DialFunc

	mu         sync.Mutex
	cache      map[string]dnsCacheEntry
	maxEntries int
}

func NewResolver(serverIP, protocol string, dial DialFunc) *Resolver {
	if protocol != "tcp" {
		protocol = "udp"
	}
	return &Resolver{
		server:     net.JoinHostPort(serverIP, "53"),
		protocol:   protocol,
		dial:       dial,
		cache:      make(map[string]dnsCacheEntry),
		maxEntries: 64,
	}
}

// Strategy: "ipv4_only", "ipv6_only", "prefer_ipv4"
func (r *Resolver) Resolve(ctx context.Context, host, strategy string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return filterByStrategy([]netip.Addr{addr}, strategy)
	}
	cacheKey := strategy + "|" + host
	now := time.Now()
	r.mu.Lock()
	if ent, ok := r.cache[cacheKey]; ok && now.Before(ent.expires) {
		out := append([]netip.Addr{}, ent.addrs...)
		r.mu.Unlock()
		return out, nil
	}
	r.mu.Unlock()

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
	minTTL := uint32(120)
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
			return nil, lastErr
		}
		return nil, fmt.Errorf("dns: no %s records found for %s", strategy, host)
	}

	if minTTL < 15 {
		minTTL = 15
	} else if minTTL > 300 {
		minTTL = 300
	}

	r.mu.Lock()
	if len(r.cache) >= r.maxEntries {
		for k, v := range r.cache {
			if now.After(v.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.maxEntries {
			for k := range r.cache {
				delete(r.cache, k)
				break
			}
		}
	}
	r.cache[cacheKey] = dnsCacheEntry{
		addrs:   append([]netip.Addr{}, collected...),
		expires: now.Add(time.Duration(minTTL) * time.Second),
	}
	r.mu.Unlock()

	return collected, nil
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
		deadline = time.Now().Add(5 * time.Second)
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
		deadline = time.Now().Add(5 * time.Second)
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
