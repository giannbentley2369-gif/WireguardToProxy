package wgconf

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
)

func randKey() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestParseGuardianStyleIPv4OnlyWithV6AllowedIPs(t *testing.T) {
	priv := randKey()
	pub := randKey()
	confText := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.128.111.34/32
DNS = 1.1.1.1, search.local
PostUp = iptables -A FORWARD -i %%i -j ACCEPT

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1
Endpoint = ashburn-2.sgw.guardianapp.com:51821
`, priv, pub)

	cfg, err := ParseWireGuardConf(confText)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if !cfg.HasIPv4() || cfg.HasIPv6() {
		t.Fatalf("expected IPv4 only, got v4=%v v6=%v", cfg.HasIPv4(), cfg.HasIPv6())
	}
	if len(cfg.DNS) != 1 || cfg.DNS[0] != "1.1.1.1" {
		t.Fatalf("unexpected DNS: %v", cfg.DNS)
	}
	if len(cfg.Warnings) != 2 {
		t.Fatalf("expected 2 warnings (DNS search domain + PostUp), got %v", cfg.Warnings)
	}
	if cfg.PrimaryEndpoint() != "ashburn-2.sgw.guardianapp.com:51821" {
		t.Fatalf("unexpected primary endpoint: %s", cfg.PrimaryEndpoint())
	}
}

func TestRejectsMismatchedAddressAndAllowedIPs(t *testing.T) {
	confText := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.0.0.2/32

[Peer]
PublicKey = %s
AllowedIPs = ::/0
Endpoint = 1.2.3.4:51820
`, randKey(), randKey())

	if _, err := ParseWireGuardConf(confText); err == nil {
		t.Fatal("expected error when Address is v4 only and AllowedIPs is v6 only")
	}
}
