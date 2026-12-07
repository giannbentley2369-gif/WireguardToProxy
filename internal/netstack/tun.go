package netstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// NetTUN is a leak-free, compact userspace gVisor TCP/IP stack implementing wireguard/tun.Device.
type NetTUN struct {
	ep       *channel.Endpoint
	stack    *stack.Stack
	events   chan tun.Event
	incoming chan *buffer.View
	done     chan struct{}
	mtu      int
	hasV4    bool
	hasV6    bool

	closeOnce sync.Once
}

func CreateNetTUN(localPrefixes []string, mtu int) (*NetTUN, error) {
	var addrs []netip.Addr
	var wantV4, wantV6 bool
	for _, raw := range localPrefixes {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, err2 := netip.ParseAddr(raw)
			if err2 != nil {
				return nil, fmt.Errorf("invalid tunnel address %q: %w", raw, err)
			}
			addrs = append(addrs, addr)
			if addr.Is4() {
				wantV4 = true
			} else {
				wantV6 = true
			}
			continue
		}
		addrs = append(addrs, pfx.Addr())
		if pfx.Addr().Is4() {
			wantV4 = true
		} else {
			wantV6 = true
		}
	}

	var netProtos []stack.NetworkProtocolFactory
	var transProtos []stack.TransportProtocolFactory
	transProtos = append(transProtos, tcp.NewProtocol, udp.NewProtocol)
	if wantV4 {
		netProtos = append(netProtos, ipv4.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol4)
	}
	if wantV6 {
		netProtos = append(netProtos, ipv6.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol6)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   netProtos,
		TransportProtocols: transProtos,
		HandleLocal:        true,
	})

	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	cubicOpt := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cubicOpt)
	modRcvOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRcvOpt)
	delayOpt := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delayOpt)

	// Right-size TCP send/receive buffers for high-BDP transatlantic WireGuard links while auto-tuning idle streams.
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 256 * 1024, Max: 4 * 1024 * 1024}
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 256 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)

	nt := &NetTUN{
		ep:       channel.New(1024, uint32(mtu), ""),
		stack:    s,
		events:   make(chan tun.Event, 4),
		incoming: make(chan *buffer.View, 1024),
		done:     make(chan struct{}),
		mtu:      mtu,
		hasV4:    wantV4,
		hasV6:    wantV6,
	}
	nt.ep.AddNotify(nt)

	if err := s.CreateNIC(1, nt.ep); err != nil {
		s.Close()
		return nil, fmt.Errorf("CreateNIC: %v", err)
	}

	for _, ip := range addrs {
		proto := ipv4.ProtocolNumber
		if ip.Is6() {
			proto = ipv6.ProtocolNumber
		}
		pa := tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
			_ = nt.Close()
			return nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, err)
		}
	}

	var routes []tcpip.Route
	if wantV4 {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if wantV6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	s.SetRouteTable(routes)

	nt.events <- tun.EventUp
	return nt, nil
}

func (nt *NetTUN) Name() (string, error)     { return "wg0", nil }
func (nt *NetTUN) File() *os.File            { return nil }
func (nt *NetTUN) Events() <-chan tun.Event  { return nt.events }
func (nt *NetTUN) MTU() (int, error)         { return nt.mtu, nil }
func (nt *NetTUN) BatchSize() int            { return 1 }

func (nt *NetTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-nt.done:
		return 0, os.ErrClosed
	case view, ok := <-nt.incoming:
		if !ok {
			return 0, os.ErrClosed
		}
		n, err := view.Read(bufs[0][offset:])
		view.Release()
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (nt *NetTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-nt.done:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range bufs {
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
		switch pkt[0] >> 4 {
		case 4:
			if nt.hasV4 {
				nt.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
			}
			pkb.DecRef()
		case 6:
			if nt.hasV6 {
				nt.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
			}
			pkb.DecRef()
		default:
			pkb.DecRef()
			return 0, syscall.EAFNOSUPPORT
		}
	}
	return len(bufs), nil
}

func (nt *NetTUN) WriteNotify() {
	pkt := nt.ep.Read()
	if pkt.IsNil() {
		return
	}
	view := pkt.ToView()
	pkt.DecRef()

	select {
	case <-nt.done:
		view.Release()
	case nt.incoming <- view:
	}
}

func (nt *NetTUN) Close() error {
	nt.closeOnce.Do(func() {
		close(nt.done)
		nt.ep.Close()
		nt.stack.RemoveNIC(1)
		nt.stack.Close()
		nt.stack.Wait()
		close(nt.events)
		for {
			select {
			case v := <-nt.incoming:
				if v != nil {
					v.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}

func toFullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv4.ProtocolNumber
	addr := ap.Addr().Unmap()
	if addr.Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: ap.Port(),
	}, proto
}

func (nt *NetTUN) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	select {
	case <-nt.done:
		return nil, net.ErrClosed
	default:
	}
	fa, proto := toFullAddr(dst)
	return gonet.DialContextTCP(ctx, nt.stack, fa, proto)
}

func (nt *NetTUN) DialUDP(dst netip.AddrPort) (*gonet.UDPConn, error) {
	select {
	case <-nt.done:
		return nil, net.ErrClosed
	default:
	}
	fa, proto := toFullAddr(dst)
	return gonet.DialUDP(nt.stack, nil, &fa, proto)
}

func (nt *NetTUN) ListenUDP() (*gonet.UDPConn, error) {
	select {
	case <-nt.done:
		return nil, net.ErrClosed
	default:
	}
	proto := ipv4.ProtocolNumber
	if !nt.hasV4 && nt.hasV6 {
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialUDP(nt.stack, nil, nil, proto)
}
