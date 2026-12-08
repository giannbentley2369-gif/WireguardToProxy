package netstack

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pipeIdleTimeout      = 10 * time.Minute
	pipeHalfCloseTimeout = 10 * time.Second
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyWithIdleTimeout(dst, src net.Conn, buf []byte, halfClosed *atomic.Bool) {
	for {
		readWait := pipeIdleTimeout
		if halfClosed.Load() {
			readWait = pipeHalfCloseTimeout
		}
		_ = src.SetReadDeadline(time.Now().Add(readWait))
		nr, er := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			nw, ew := dst.Write(buf[:nr])
			if ew != nil || nw != nr {
				break
			}
		}
		if er != nil {
			break
		}
	}
}

func bidirectionalPipe(a, b net.Conn) {
	var wg sync.WaitGroup
	var halfClosed atomic.Bool
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		copyWithIdleTimeout(dst, src, *bufPtr, &halfClosed)
		halfClosed.Store(true)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			_ = dst.SetReadDeadline(time.Now().Add(pipeHalfCloseTimeout))
		} else {
			_ = dst.Close()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.r.Read(p)
}

func (bc *bufferedConn) CloseWrite() error {
	if cw, ok := bc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return bc.Conn.Close()
}

func (tl *TunnelListener) acceptLoop() {
	defer close(tl.acceptStopped)
	for {
		conn, err := tl.listener.Accept()
		if err != nil {
			select {
			case <-tl.acceptStop:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go tl.serveClient(conn)
	}
}

func (tl *TunnelListener) checkProxyAuth(user, pass string) bool {
	cfg := tl.getConfig()
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.ProxyUsername)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.ProxyPassword)) == 1
	return uOK && pOK
}

// Local-only header flag allowing internal Tester to mark its SOCKS5/HTTP check ephemeral!
// In SOCKS5 we support username "wgproxy" normally, OR Tester calls DialTarget directly in-process!
// Calling DialTarget in-process from Tester avoids even loopback socket overhead while testing the exact tunnel!
// Wait: Tester can ALSO test through real SOCKS5 on loopback with a per-tunnel ephemeral marker so even the SOCKS5 listener is tested end-to-end!
var ephemeralTestTokens sync.Map // token -> proxyID

func RegisterEphemeralTestToken(token string, proxyID int64) {
	ephemeralTestTokens.Store(token, proxyID)
}

func UnregisterEphemeralTestToken(token string) {
	ephemeralTestTokens.Delete(token)
}

func (tl *TunnelListener) checkProxyAuthWithMode(user, pass string) (authed bool, ephemeral bool) {
	if strings.HasPrefix(user, "__wgtest_") {
		if idAny, ok := ephemeralTestTokens.Load(user); ok && idAny.(int64) == tl.ID {
			cfg := tl.getConfig()
			if subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.ProxyPassword)) == 1 {
				return true, true
			}
		}
		return false, false
	}
	return tl.checkProxyAuth(user, pass), false
}

func (tl *TunnelListener) serveClient(rawConn net.Conn) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(45 * time.Second)
	}
	_ = rawConn.SetDeadline(time.Now().Add(20 * time.Second))

	br := bufio.NewReaderSize(rawConn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	conn := &bufferedConn{Conn: rawConn, r: br}
	if first[0] == 0x05 {
		tl.serveSOCKS5(conn)
	} else {
		tl.serveHTTPProxy(conn, br)
	}
}

func (tl *TunnelListener) serveSOCKS5(conn net.Conn) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		_ = conn.Close()
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		_ = conn.Close()
		return
	}
	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		_ = conn.Close()
		return
	}

	// RFC 1929 Username/Password subnegotiation
	var subVer [2]byte
	if _, err := io.ReadFull(conn, subVer[:]); err != nil || subVer[0] != 0x01 {
		_ = conn.Close()
		return
	}
	uBuf := make([]byte, int(subVer[1]))
	if _, err := io.ReadFull(conn, uBuf); err != nil {
		_ = conn.Close()
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		_ = conn.Close()
		return
	}
	pBuf := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pBuf); err != nil {
		_ = conn.Close()
		return
	}

	authed, ephemeral := tl.checkProxyAuthWithMode(string(uBuf), string(pBuf))
	if !authed {
		_, _ = conn.Write([]byte{0x01, 0x01})
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		_ = conn.Close()
		return
	}

	// SOCKS5 Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		_ = conn.Close()
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var targetHost string
	switch atyp {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(conn, ip4[:]); err != nil {
			_ = conn.Close()
			return
		}
		targetHost = net.IP(ip4[:]).String()
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(conn, ip6[:]); err != nil {
			_ = conn.Close()
			return
		}
		targetHost = net.IP(ip6[:]).String()
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			_ = conn.Close()
			return
		}
		dBuf := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(conn, dBuf); err != nil {
			_ = conn.Close()
			return
		}
		targetHost = string(dBuf)
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		_ = conn.Close()
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf[:]))

	switch cmd {
	case 0x01: // CONNECT
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		remote, release, err := tl.DialTarget(ctx, targetHost, targetPort, ephemeral)
		cancel()
		if err != nil {
			code := byte(0x01) // General SOCKS server failure
			if strings.Contains(err.Error(), "address family rejected") {
				code = 0x08 // Address type not supported
			}
			_, _ = conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			_ = conn.Close()
			return
		}
		defer release()
		_ = conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			_ = remote.Close()
			_ = conn.Close()
			return
		}
		bidirectionalPipe(conn, remote)

	case 0x03: // UDP ASSOCIATE
		tl.serveSOCKS5UDPAssociate(conn, ephemeral)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
	}
}

func (tl *TunnelListener) serveSOCKS5UDPAssociate(ctrl net.Conn, ephemeral bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	st, err := tl.Acquire(ctx, ephemeral)
	cancel()
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = ctrl.Close()
		return
	}
	defer tl.Release(ephemeral)

	localTCP, _ := ctrl.LocalAddr().(*net.TCPAddr)
	bindIP := net.IPv4zero
	netFam := "udp4"
	if localTCP != nil && localTCP.IP != nil {
		bindIP = localTCP.IP
		if bindIP.To4() == nil {
			netFam = "udp6"
		}
	}
	udpRelay, err := net.ListenUDP(netFam, &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = ctrl.Close()
		return
	}
	defer udpRelay.Close()

	tunUDP, err := st.nt.ListenUDP()
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = ctrl.Close()
		return
	}
	defer tunUDP.Close()

	relayAddr := udpRelay.LocalAddr().(*net.UDPAddr)
	reply := make([]byte, 0, 22)
	reply = append(reply, 0x05, 0x00, 0x00)
	if ip4 := bindIP.To4(); ip4 != nil {
		reply = append(reply, 0x01)
		reply = append(reply, ip4...)
	} else {
		reply = append(reply, 0x04)
		reply = append(reply, bindIP.To16()...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(relayAddr.Port))
	reply = append(reply, pb[:]...)

	_ = ctrl.SetDeadline(time.Time{})
	if _, err := ctrl.Write(reply); err != nil {
		_ = ctrl.Close()
		return
	}

	var clientMu sync.Mutex
	var clientUDPAddr *net.UDPAddr
	done := make(chan struct{})

	// Client -> Tunnel UDP
	go func() {
		buf := make([]byte, 4096)
		for {
			n, caddr, err := udpRelay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 || buf[2] != 0x00 {
				continue
			}
			clientMu.Lock()
			clientUDPAddr = caddr
			clientMu.Unlock()

			var host string
			off := 4
			switch buf[3] {
			case 0x01:
				if n < 10 {
					continue
				}
				host = net.IP(buf[4:8]).String()
				off = 8
			case 0x04:
				if n < 22 {
					continue
				}
				host = net.IP(buf[4:20]).String()
				off = 20
			case 0x03:
				l := int(buf[4])
				if n < 5+l+2 {
					continue
				}
				host = string(buf[5 : 5+l])
				off = 5 + l
			default:
				continue
			}
			port := binary.BigEndian.Uint16(buf[off : off+2])
			payload := buf[off+2 : n]

			rctx, rcancel := context.WithTimeout(context.Background(), 4*time.Second)
			addrs, err := st.resolver.Resolve(rctx, host, st.strategy)
			rcancel()
			if err != nil || len(addrs) == 0 {
				continue
			}
			dst := &net.UDPAddr{IP: net.IP(addrs[0].AsSlice()), Port: int(port)}
			_, _ = tunUDP.WriteTo(payload, dst)
		}
	}()

	// Tunnel UDP -> Client
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := tunUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			clientMu.Lock()
			caddr := clientUDPAddr
			clientMu.Unlock()
			if caddr == nil {
				continue
			}
			ua, ok := raddr.(*net.UDPAddr)
			if !ok {
				continue
			}
			pkt := make([]byte, 0, 22+n)
			pkt = append(pkt, 0x00, 0x00, 0x00)
			if ip4 := ua.IP.To4(); ip4 != nil {
				pkt = append(pkt, 0x01)
				pkt = append(pkt, ip4...)
			} else {
				pkt = append(pkt, 0x04)
				pkt = append(pkt, ua.IP.To16()...)
			}
			var p [2]byte
			binary.BigEndian.PutUint16(p[:], uint16(ua.Port))
			pkt = append(pkt, p[:]...)
			pkt = append(pkt, buf[:n]...)
			_, _ = udpRelay.WriteToUDP(pkt, caddr)
		}
	}()

	// Wait until TCP control socket closes
	var tmp [16]byte
	_, _ = ctrl.Read(tmp[:])
	close(done)
	_ = ctrl.Close()
}

func parseProxyBasicAuth(header string) (string, string, bool) {
	if len(header) < 6 || !strings.EqualFold(header[:6], "basic ") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return "", "", false
	}
	u, p, ok := strings.Cut(string(raw), ":")
	return u, p, ok
}

func (tl *TunnelListener) serveHTTPProxy(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	user, pass, ok := parseProxyBasicAuth(req.Header.Get("Proxy-Authorization"))
	authed, ephemeral := false, false
	if ok {
		authed, ephemeral = tl.checkProxyAuthWithMode(user, pass)
	}
	if !authed {
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"wgproxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		_ = conn.Close()
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			_ = conn.Close()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		remote, release, err := tl.DialTarget(ctx, host, port, ephemeral)
		cancel()
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			_ = conn.Close()
			return
		}
		defer release()
		_ = conn.SetDeadline(time.Time{})
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = remote.Close()
			_ = conn.Close()
			return
		}
		bidirectionalPipe(conn, remote)
		return
	}

	// Plain HTTP proxy request (e.g. GET http://api.ipify.org/ HTTP/1.1)
	defer req.Body.Close()
	targetHost := req.URL.Hostname()
	if targetHost == "" {
		targetHost, _, _ = net.SplitHostPort(req.Host)
		if targetHost == "" {
			targetHost = req.Host
		}
	}
	portStr := req.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		_ = conn.Close()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	remote, release, err := tl.DialTarget(ctx, targetHost, port, ephemeral)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		_ = conn.Close()
		return
	}
	defer release()
	defer remote.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(60 * time.Second))

	req.RequestURI = ""
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	if err := req.Write(remote); err != nil {
		_ = conn.Close()
		return
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	_, _ = io.CopyBuffer(conn, remote, *bufPtr)
	_ = conn.Close()
}
