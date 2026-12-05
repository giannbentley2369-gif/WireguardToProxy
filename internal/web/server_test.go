package web

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
)

func makeKey() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

func makeConf() string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.66.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = %s
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
`, makeKey(), makeKey())
}

func TestWebAPIPasteExportSettingsAndCSRF(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.AppConfig{
		DataDir:       tmp,
		WebUIPort:     18080,
		LogLevel:      "INFO",
		AllowedHosts:  map[string]struct{}{"127.0.0.1": {}, "localhost": {}},
		ListenHost:    "127.0.0.1",
		WebUIUsername: "admin",
	}
	svc, err := BuildServices(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Shutdown()

	srv, err := NewServer(svc)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Healthz works without CSRF
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/healthz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}

	// 2. Dashboard HTML renders
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WireGuard → Proxy") {
		t.Fatalf("dashboard failed: code=%d", rec.Code)
	}

	// 3. POST without CSRF header is blocked (403)
	pasteBody, _ := json.Marshal(map[string]any{"name": "us-ny-1", "text": makeConf(), "enable": true})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/api/proxies/paste", bytes.NewReader(pasteBody))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", rec.Code)
	}

	// 4. POST with X-Requested-With: wgproxy adds proxy
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/api/proxies/paste", bytes.NewReader(pasteBody))
	req.Header.Set("X-Requested-With", "wgproxy")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("paste failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Export returns socks5 URL
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/api/export?scheme=socks5&download=false", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "socks5://wgproxy:") {
		t.Fatalf("unexpected export: %d %q", rec.Code, rec.Body.String())
	}

	// 6. Update idle_timeout and direct_domains via PUT /api/settings
	settingsBody, _ := json.Marshal(map[string]any{
		"idle_timeout":   120,
		"direct_domains": "content.googleapis.com, alkalimakersuite-pa.clients6.google.com",
	})
	req = httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/api/settings", bytes.NewReader(settingsBody))
	req.Header.Set("X-Requested-With", "wgproxy")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings failed: %d %s", rec.Code, rec.Body.String())
	}
	loaded := svc.Store.Load()
	if loaded.IdleTimeout != 120 || !strings.Contains(loaded.DirectDomains, "content.googleapis.com") {
		t.Fatalf("unexpected stored settings: %+v", loaded)
	}
}
