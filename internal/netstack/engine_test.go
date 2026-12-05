package netstack

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/logs"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func genWGKeyPair(t *testing.T) (privB64, pubB64, privHex, pubHex string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub),
		hex.EncodeToString(priv[:]),
		hex.EncodeToString(pub)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// startInMemoryWGServer spins up a real WireGuard peer on 127.0.0.1:<udpPort> with virtual IP 10.77.0.1,
// serving DNS on 10.77.0.1:53 ("exit.wg.test" -> 10.77.0.1), HTTP on 10.77.0.1:80, and UDP echo on 10.77.0.1:9999!
func startInMemoryWGServer(t *testing.T, clientPubHex string) (udpPort int, serverPubB64 string, cleanup func()) {
	t.Helper()
	_, srvPubB64, srvPrivHex, _ := genWGKeyPair(t)

	nt, err := CreateNetTUN([]string{"10.77.0.1/24"}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	bind := NewDirectBind()
	logger := &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}}
	dev := device.NewDevice(nt, bind, logger)

	ipc := fmt.Sprintf("private_key=%s\npublic_key=%s\nreplace_allowed_ips=true\nallowed_ip=10.77.0.2/32\n", srvPrivHex, clientPubHex)
	if err := dev.IpcSet(ipc); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	bind.mu.Lock()
	uPort := bind.v4.LocalAddr().(*net.UDPAddr).Port
	bind.mu.Unlock()

	// 1. Minimal DNS responder on 10.77.0.1:53 answering any A query with 10.77.0.1
	dnsConn, err := gonet.DialUDP(nt.stack, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Build DNS response copying question and appending 1 A answer -> 10.77.0.1
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[0], buf[1]) // ID
			resp = append(resp, 0x81, 0x80)     // QR=1, RD=1, RA=1
			resp = append(resp, buf[4], buf[5]) // QDCOUNT
			resp = append(resp, 0x00, 0x01)     // ANCOUNT=1
			resp = append(resp, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, buf[12:n]...)
			// Name pointer 0xC00C, Type A (1), Class IN (1), TTL 60, RDLEN 4, 10.77.0.1
			resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 10, 77, 0, 1)
			_, _ = dnsConn.WriteTo(resp, addr)
		}
	}()

	// 2. HTTP server on 10.77.0.1:80
	httpLn, err := gonet.ListenTCP(nt.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"ip":"%s"}`, host))
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()

	// 3. UDP echo server on 10.77.0.1:9999
	echoConn, err := gonet.DialUDP(nt.stack, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}), Port: 9999}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteTo([]byte("echo:"+string(buf[:n])), addr)
		}
	}()

	return uPort, srvPubB64, func() {
		_ = httpSrv.Close()
		_ = dnsConn.Close()
		_ = echoConn.Close()
		dev.Close()
		_ = bind.Close()
		_ = nt.Close()
	}
}

func TestOnDemandWireGuardSOCKS5AndHTTPAndIdleSleep(t *testing.T) {
	cliPrivB64, _, _, cliPubHex := genWGKeyPair(t)
	srvPort, srvPubB64, stopSrv := startInMemoryWGServer(t, cliPubHex)
	defer stopSrv()

	// Direct host HTTP server to verify direct_domains bypass WITHOUT waking tunnel
	directLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	directPort := directLn.Addr().(*net.TCPAddr).Port
	directSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "direct-ok")
		}),
	}
	go func() { _ = directSrv.Serve(directLn) }()
	defer directSrv.Close()

	tmp := t.TempDir()
	cfg := config.AppConfig{
		DataDir:       tmp,
		WebUIPort:     freePort(t),
		LogLevel:      "INFO",
		AllowedHosts:  map[string]struct{}{"127.0.0.1": {}},
		ListenHost:    "127.0.0.1",
		DirectDomains: []string{"localhost"},
	}
	database, err := db.Open(filepath.Join(tmp, "wgproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	store := settings.NewStore(database)
	s, err := store.EnsureInitialized()
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := freePort(t)
	_, _, err = store.Update(map[string]any{
		"upstream_host":    "",
		"port_range_start": proxyPort,
		"port_range_end":   proxyPort + 20,
		"idle_timeout":     1, // 1 second idle sleep for fast testing!
	})
	if err != nil {
		t.Fatal(err)
	}

	confText := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32
DNS = 10.77.0.1

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:%d
AllowedIPs = 0.0.0.0/0
`, cliPrivB64, srvPubB64, srvPort)

	proxyID, err := database.InsertProxy(db.InsertProxyParams{
		Name:       "test-wg",
		ConfText:   confText,
		PrivateKey: cliPrivB64,
		PeerKeys:   srvPubB64,
		Endpoint:   fmt.Sprintf("127.0.0.1:%d", srvPort),
		Port:       proxyPort,
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	hub := logs.NewHub(200, 30, 100)
	eng := NewEngine(cfg, database, store, hub, UpstreamBridge{})
	eng.Start()
	defer eng.Shutdown()

	// Wait until listener is ready in standby state (0 active tunnels!)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if eng.ProxyStates()[proxyID] == "standby" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st := eng.ProxyStates()[proxyID]; st != "standby" {
		t.Fatalf("expected initial standby state, got %q", st)
	}

	// 1. Direct domain bypass ("localhost") MUST NOT wake the sleeping WireGuard tunnel!
	httpConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.StdEncoding.EncodeToString([]byte(s.ProxyUsername + ":" + s.ProxyPassword))
	_, _ = fmt.Fprintf(httpConn, "GET http://localhost:%d/ HTTP/1.1\r\nHost: localhost:%d\r\nProxy-Authorization: Basic %s\r\n\r\n", directPort, directPort, authB64)
	resp, err := http.ReadResponse(bufio.NewReader(httpConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = httpConn.Close()
	if string(body) != "direct-ok" {
		t.Fatalf("unexpected direct bypass body: %q", string(body))
	}
	if st := eng.ProxyStates()[proxyID]; st != "standby" {
		t.Fatalf("direct_domains bypass should not have woken tunnel, got state %q", st)
	}

	// 2. Ephemeral health test token wakes tunnel, succeeds over in-tunnel DNS + WG, and IMMEDIATELY returns to standby!
	tok := "__wgtest_ephemeral1"
	RegisterEphemeralTestToken(tok, proxyID)
	ephOut := socks5HTTPGet(t, proxyPort, tok, s.ProxyPassword, "exit.wg.test", 80)
	UnregisterEphemeralTestToken(tok)
	if !strings.Contains(ephOut, "10.77.0.2") {
		t.Fatalf("unexpected ephemeral tunnel response: %s", ephOut)
	}
	time.Sleep(60 * time.Millisecond)
	if st := eng.ProxyStates()[proxyID]; st != "standby" {
		t.Fatalf("ephemeral test should immediately put tunnel back to standby, got %q", st)
	}

	// 3. Real SOCKS5 connection wakes tunnel and keeps it awake ("running") until idle_timeout!
	realOut := socks5HTTPGet(t, proxyPort, s.ProxyUsername, s.ProxyPassword, "exit.wg.test", 80)
	if !strings.Contains(realOut, "10.77.0.2") {
		t.Fatalf("unexpected SOCKS5 tunnel response: %s", realOut)
	}
	if st := eng.ProxyStates()[proxyID]; st != "running" {
		t.Fatalf("expected tunnel running after real traffic, got %q", st)
	}

	// 4. HTTP Proxy CONNECT on the exact same port while tunnel is warm!
	connectConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(connectConn, "CONNECT exit.wg.test:80 HTTP/1.1\r\nHost: exit.wg.test:80\r\nProxy-Authorization: Basic %s\r\n\r\n", authB64)
	br := bufio.NewReader(connectConn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v status=%v", err, cResp)
	}
	_, _ = io.WriteString(connectConn, "GET / HTTP/1.1\r\nHost: exit.wg.test\r\nConnection: close\r\n\r\n")
	innerResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	innerBody, _ := io.ReadAll(innerResp.Body)
	_ = innerResp.Body.Close()
	_ = connectConn.Close()
	if !strings.Contains(string(innerBody), "10.77.0.2") {
		t.Fatalf("unexpected HTTP CONNECT body: %s", string(innerBody))
	}

	// 5. SOCKS5 UDP ASSOCIATE echo through tunnel!
	udpReply := socks5UDPEcho(t, proxyPort, s.ProxyUsername, s.ProxyPassword, "exit.wg.test", 9999, "hello-wg")
	if udpReply != "echo:hello-wg" {
		t.Fatalf("unexpected SOCKS5 UDP reply: %q", udpReply)
	}

	// 6. Trigger idle reap after 1.1s and verify tunnel returns to "standby"!
	time.Sleep(1200 * time.Millisecond)
	eng.reapIdle(time.Now())
	if st := eng.ProxyStates()[proxyID]; st != "standby" {
		t.Fatalf("expected tunnel to return to standby after idle timeout, got %q", st)
	}

	// 7. Re-waking after sleep works seamlessly!
	realOut2 := socks5HTTPGet(t, proxyPort, s.ProxyUsername, s.ProxyPassword, "exit.wg.test", 80)
	if !strings.Contains(realOut2, "10.77.0.2") {
		t.Fatalf("re-wake failed: %s", realOut2)
	}
	_ = context.Background()
}

func socks5HTTPGet(t *testing.T, proxyPort int, user, pass, targetHost string, targetPort int) string {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))

	// Greeting + RFC1929 auth
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	var g [2]byte
	if _, err := io.ReadFull(c, g[:]); err != nil || g[1] != 0x02 {
		t.Fatalf("greeting failed: %v %v", err, g)
	}
	auth := append([]byte{0x01, byte(len(user))}, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	_, _ = c.Write(auth)
	if _, err := io.ReadFull(c, g[:]); err != nil || g[1] != 0x00 {
		t.Fatalf("auth failed: %v %v", err, g)
	}

	// CONNECT domain
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}, targetHost...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(targetPort))
	req = append(req, pb[:]...)
	_, _ = c.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed: %v %v", err, rep)
	}

	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	raw, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func socks5UDPEcho(t *testing.T, proxyPort int, user, pass, targetHost string, targetPort int, msg string) string {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))

	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x02})
	var g [2]byte
	_, _ = io.ReadFull(ctrl, g[:])
	auth := append([]byte{0x01, byte(len(user))}, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	_, _ = ctrl.Write(auth)
	_, _ = io.ReadFull(ctrl, g[:])

	// UDP ASSOCIATE
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed: %v %v", err, rep)
	}
	relayIP := net.IP(rep[4:8])
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	_ = netip.Addr{}

	uConn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: relayIP, Port: relayPort})
	if err != nil {
		t.Fatal(err)
	}
	defer uConn.Close()
	_ = uConn.SetDeadline(time.Now().Add(5 * time.Second))

	pkt := append([]byte{0x00, 0x00, 0x00, 0x03, byte(len(targetHost))}, targetHost...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(targetPort))
	pkt = append(pkt, pb[:]...)
	pkt = append(pkt, msg...)

	if _, err := uConn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := uConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[10:n])
}
