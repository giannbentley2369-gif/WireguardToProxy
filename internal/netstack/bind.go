package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// wgEndpoint implements conn.Endpoint with minimal allocations.
type wgEndpoint struct {
	dst netip.AddrPort
	src netip.Addr
}

func (e *wgEndpoint) ClearSrc()           { e.src = netip.Addr{} }
func (e *wgEndpoint) SrcToString() string { return e.src.String() }
func (e *wgEndpoint) DstToString() string { return e.dst.String() }
func (e *wgEndpoint) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *wgEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *wgEndpoint) SrcIP() netip.Addr   { return e.src }

// DirectBind is an ultra-low-memory conn.Bind (BatchSize=1) avoiding StdNetBind's 8 MiB GRO buffers.
type DirectBind struct {
	mu    sync.Mutex
	v4    *net.UDPConn
	v6    *net.UDPConn
	isOpen bool
}

func NewDirectBind() *DirectBind {
	return &DirectBind{}
}

func (b *DirectBind) BatchSize() int { return 1 }

func parseEndpointAP(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func (b *DirectBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := parseEndpointAP(s)
	if err != nil {
		return nil, err
	}
	return &wgEndpoint{dst: ap}, nil
}

func (b *DirectBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.isOpen {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	var fns []conn.ReceiveFunc
	var actualPort uint16

	v4, err4 := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err4 == nil {
		_ = v4.SetReadBuffer(2 * 1024 * 1024)
		_ = v4.SetWriteBuffer(2 * 1024 * 1024)
		b.v4 = v4
		actualPort = uint16(v4.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, b.makeReceive(v4))
	}

	v6Port := int(port)
	if v6Port == 0 && actualPort != 0 {
		v6Port = int(actualPort)
	}
	v6, err6 := net.ListenUDP("udp6", &net.UDPAddr{Port: v6Port})
	if err6 != nil && port == 0 {
		v6, err6 = net.ListenUDP("udp6", &net.UDPAddr{Port: 0})
	}
	if err6 == nil {
		_ = v6.SetReadBuffer(2 * 1024 * 1024)
		_ = v6.SetWriteBuffer(2 * 1024 * 1024)
		b.v6 = v6
		if actualPort == 0 {
			actualPort = uint16(v6.LocalAddr().(*net.UDPAddr).Port)
		}
		fns = append(fns, b.makeReceive(v6))
	}

	if len(fns) == 0 {
		return nil, 0, err4
	}
	b.isOpen = true
	return fns, actualPort, nil
}

func (b *DirectBind) makeReceive(u *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := u.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &wgEndpoint{dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
}

func (b *DirectBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.isOpen = false
	var err error
	if b.v4 != nil {
		if e := b.v4.Close(); e != nil {
			err = e
		}
		b.v4 = nil
	}
	if b.v6 != nil {
		if e := b.v6.Close(); e != nil && err == nil {
			err = e
		}
		b.v6 = nil
	}
	return err
}

func (b *DirectBind) SetMark(mark uint32) error { return nil }

func (b *DirectBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	wep, ok := ep.(*wgEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	v4, v6 := b.v4, b.v6
	b.mu.Unlock()

	dst := wep.dst
	var u *net.UDPConn
	if dst.Addr().Is4() {
		u = v4
	} else {
		u = v6
	}
	if u == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := u.WriteToUDPAddrPort(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

// UDPPacketRelay abstracts an upstream SOCKS5 UDP ASSOCIATE session without circular imports.
type UDPPacketRelay interface {
	WriteToAddrPort(payload []byte, dst netip.AddrPort) (int, error)
	ReadFromAddrPort(buf []byte) (int, netip.AddrPort, error)
	LocalAddr() net.Addr
	Close() error
}

type RelayDialer func(ctx context.Context) (UDPPacketRelay, error)

// RelayBind implements conn.Bind over an Upstream SOCKS5 UDP ASSOCIATE relay.
type RelayBind struct {
	dial   RelayDialer
	mu     sync.Mutex
	relay  UDPPacketRelay
	closed bool
}

func NewRelayBind(dial RelayDialer) *RelayBind {
	return &RelayBind{dial: dial}
}

func (b *RelayBind) BatchSize() int { return 1 }

func (b *RelayBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := parseEndpointAP(s)
	if err != nil {
		return nil, err
	}
	return &wgEndpoint{dst: ap}, nil
}

func (b *RelayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.relay != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	relay, err := b.dial(ctx)
	if err != nil {
		return nil, 0, err
	}
	b.closed = false
	b.relay = relay
	var localPort uint16 = 1
	if ua, ok := relay.LocalAddr().(*net.UDPAddr); ok {
		localPort = uint16(ua.Port)
	}
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := relay.ReadFromAddrPort(packets[0])
		if err != nil {
			b.mu.Lock()
			closed := b.closed
			b.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &wgEndpoint{dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{fn}, localPort, nil
}

func (b *RelayBind) Close() error {
	b.mu.Lock()
	b.closed = true
	r := b.relay
	b.relay = nil
	b.mu.Unlock()
	if r != nil {
		return r.Close()
	}
	return nil
}

func (b *RelayBind) SetMark(mark uint32) error { return nil }

func (b *RelayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	wep, ok := ep.(*wgEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	r := b.relay
	b.mu.Unlock()
	if r == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := r.WriteToAddrPort(buf, wep.dst); err != nil {
			return err
		}
	}
	return nil
}
