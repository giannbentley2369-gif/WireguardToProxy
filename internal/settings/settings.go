package settings

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

const UIPasswordKey = "ui_password_hash"

var (
	gomemlimitRe     = regexp.MustCompile(`^\d+(B|KiB|MiB|GiB|TiB)?$`)
	testURLRe        = regexp.MustCompile(`^https?://[^\s/]+`)
	passwordAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func GeneratePassword(length int) string {
	if length <= 0 {
		length = 20
	}
	b := make([]byte, length)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			b[i] = passwordAlphabet[i%len(passwordAlphabet)]
		} else {
			b[i] = passwordAlphabet[n.Int64()]
		}
	}
	return string(b)
}

type Settings struct {
	UpstreamHost         string  `json:"upstream_host"`
	UpstreamPort         int     `json:"upstream_port"`
	UpstreamUsername     string  `json:"upstream_username"`
	UpstreamPassword     string  `json:"upstream_password"`
	ProxyUsername        string  `json:"proxy_username"`
	ProxyPassword        string  `json:"proxy_password"`
	PublicHost           string  `json:"public_host"`
	PortRangeStart       int     `json:"port_range_start"`
	PortRangeEnd         int     `json:"port_range_end"`
	BootstrapDNS         string  `json:"bootstrap_dns"`
	BootstrapDNSProtocol string  `json:"bootstrap_dns_protocol"`
	TunnelDNSFallback    string  `json:"tunnel_dns_fallback"`
	DefaultMTU           int     `json:"default_mtu"`
	DefaultKeepalive     int     `json:"default_keepalive"`
	LogLevel             string  `json:"log_level"`
	ShardSize            int     `json:"shard_size"`
	ShardStartDelay      float64 `json:"shard_start_delay"`
	GoMemLimit           string  `json:"gomemlimit"`
	IdleTimeout          int     `json:"idle_timeout"`
	DirectDomains        string  `json:"direct_domains"`
	TestURL              string  `json:"test_url"`
	TestTimeout          float64 `json:"test_timeout"`
	TestConcurrency      int     `json:"test_concurrency"`
	AutoTestInterval     int     `json:"auto_test_interval"`
	GeoViaUpstream       bool    `json:"geo_via_upstream"`
}

func Default() Settings {
	return Settings{
		UpstreamHost:         "127.0.0.1",
		UpstreamPort:         2080,
		UpstreamUsername:     "",
		UpstreamPassword:     "",
		ProxyUsername:        "wgproxy",
		ProxyPassword:        "",
		PublicHost:           "",
		PortRangeStart:       20000,
		PortRangeEnd:         20999,
		BootstrapDNS:         "1.1.1.1",
		BootstrapDNSProtocol: "udp",
		TunnelDNSFallback:    "1.1.1.1",
		DefaultMTU:           1380,
		DefaultKeepalive:     25,
		LogLevel:             "warn",
		ShardSize:            100,
		ShardStartDelay:      0,
		GoMemLimit:           "256MiB",
		IdleTimeout:          1800,
		DirectDomains:        "",
		TestURL:              "https://api.ipify.org",
		TestTimeout:          15.0,
		TestConcurrency:      15,
		AutoTestInterval:     0,
		GeoViaUpstream:       true,
	}
}

func (s Settings) UpstreamEnabled() bool {
	return strings.TrimSpace(s.UpstreamHost) != ""
}

func (s Settings) ToMap() map[string]any {
	raw, _ := json.Marshal(s)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

var EngineKeys = map[string]struct{}{
	"upstream_host":          {},
	"upstream_port":          {},
	"upstream_username":      {},
	"upstream_password":      {},
	"proxy_username":         {},
	"proxy_password":         {},
	"bootstrap_dns":          {},
	"bootstrap_dns_protocol": {},
	"tunnel_dns_fallback":    {},
	"default_mtu":            {},
	"default_keepalive":      {},
	"log_level":              {},
	"shard_size":             {},
	"gomemlimit":             {},
	"idle_timeout":           {},
	"direct_domains":         {},
}

var knownFields = func() map[string]struct{} {
	m := Default().ToMap()
	out := make(map[string]struct{}, len(m))
	for k := range m {
		out[k] = struct{}{}
	}
	return out
}()

func checkNoWhitespace(v, what string) error {
	for _, r := range v {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return fmt.Errorf("%s must not contain spaces or control characters", what)
		}
	}
	return nil
}

func Validate(raw map[string]any) (Settings, error) {
	base := Default().ToMap()
	for k, v := range raw {
		if _, ok := knownFields[k]; ok {
			base[k] = v
		}
	}
	encoded, err := json.Marshal(base)
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	dec := json.NewDecoder(strings.NewReader(string(encoded)))
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("invalid setting type: %v", err)
	}

	s.UpstreamHost = strings.TrimSpace(s.UpstreamHost)
	if s.UpstreamHost != "" && !(wgconf.IsIP(s.UpstreamHost) || wgconf.IsHostname(s.UpstreamHost)) {
		return Settings{}, fmt.Errorf("upstream_host: must be an IP address or host name (no scheme, no port)")
	}
	if s.UpstreamPort < 1 || s.UpstreamPort > 65535 {
		return Settings{}, fmt.Errorf("upstream_port: must be between 1 and 65535")
	}
	if len(s.UpstreamUsername) > 255 || len(s.UpstreamPassword) > 255 {
		return Settings{}, fmt.Errorf("upstream credentials must be at most 255 characters")
	}

	if len(s.ProxyUsername) < 1 || len(s.ProxyUsername) > 64 {
		return Settings{}, fmt.Errorf("proxy_username: must be 1 to 64 characters")
	}
	if err := checkNoWhitespace(s.ProxyUsername, "username"); err != nil {
		return Settings{}, fmt.Errorf("proxy_username: %v", err)
	}
	if strings.Contains(s.ProxyUsername, ":") {
		return Settings{}, fmt.Errorf("proxy_username: username must not contain ':'")
	}
	if len(s.ProxyPassword) > 128 {
		return Settings{}, fmt.Errorf("proxy_password: must be at most 128 characters")
	}
	if err := checkNoWhitespace(s.ProxyPassword, "password"); err != nil {
		return Settings{}, fmt.Errorf("proxy_password: %v", err)
	}

	pub, err := config.ParsePublicHost(s.PublicHost)
	if err != nil {
		return Settings{}, fmt.Errorf("public_host: %v", err)
	}
	s.PublicHost = pub

	if s.PortRangeStart < 1024 || s.PortRangeStart > 65535 {
		return Settings{}, fmt.Errorf("port_range_start: must be between 1024 and 65535")
	}
	if s.PortRangeEnd < 1024 || s.PortRangeEnd > 65535 {
		return Settings{}, fmt.Errorf("port_range_end: must be between 1024 and 65535")
	}
	if s.PortRangeStart > s.PortRangeEnd {
		return Settings{}, fmt.Errorf("port_range_start must not be greater than port_range_end")
	}

	s.BootstrapDNS = strings.TrimSpace(s.BootstrapDNS)
	if addr, err := netip.ParseAddr(s.BootstrapDNS); err != nil || addr.Zone() != "" {
		return Settings{}, fmt.Errorf("bootstrap_dns: must be an IP address")
	} else {
		s.BootstrapDNS = addr.String()
	}

	if s.BootstrapDNSProtocol != "udp" && s.BootstrapDNSProtocol != "tcp" {
		return Settings{}, fmt.Errorf("bootstrap_dns_protocol: must be 'udp' or 'tcp'")
	}

	s.TunnelDNSFallback = strings.TrimSpace(s.TunnelDNSFallback)
	if addr, err := netip.ParseAddr(s.TunnelDNSFallback); err != nil || addr.Zone() != "" {
		return Settings{}, fmt.Errorf("tunnel_dns_fallback: must be an IP address")
	} else {
		s.TunnelDNSFallback = addr.String()
	}

	if s.DefaultMTU < 1000 || s.DefaultMTU > 9000 {
		return Settings{}, fmt.Errorf("default_mtu: must be between 1000 and 9000")
	}
	if s.DefaultKeepalive < 0 || s.DefaultKeepalive > 3600 {
		return Settings{}, fmt.Errorf("default_keepalive: must be between 0 and 3600")
	}

	switch s.LogLevel {
	case "trace", "debug", "info", "warn", "error":
	default:
		return Settings{}, fmt.Errorf("log_level: must be trace, debug, info, warn, or error")
	}

	if s.ShardSize < 1 || s.ShardSize > 1000 {
		return Settings{}, fmt.Errorf("shard_size: must be between 1 and 1000")
	}
	if s.ShardStartDelay < 0 || s.ShardStartDelay > 120 {
		return Settings{}, fmt.Errorf("shard_start_delay: must be between 0 and 120")
	}

	s.GoMemLimit = strings.TrimSpace(s.GoMemLimit)
	if s.GoMemLimit != "" && !gomemlimitRe.MatchString(s.GoMemLimit) {
		return Settings{}, fmt.Errorf("gomemlimit: use a Go memory size such as 64MiB, or leave empty to disable")
	}

	if s.IdleTimeout < 0 || s.IdleTimeout > 86400 {
		return Settings{}, fmt.Errorf("idle_timeout: must be between 0 and 86400 seconds")
	}

	// Normalize direct_domains (comma-separated domains or .suffixes)
	if s.DirectDomains != "" {
		var cleaned []string
		for _, item := range strings.Split(s.DirectDomains, ",") {
			d := strings.ToLower(strings.TrimSpace(item))
			d = strings.TrimPrefix(d, "*.")
			if d == "" {
				continue
			}
			check := strings.TrimPrefix(d, ".")
			if !wgconf.IsHostname(check) {
				return Settings{}, fmt.Errorf("direct_domains: invalid domain %q", item)
			}
			cleaned = append(cleaned, d)
		}
		s.DirectDomains = strings.Join(cleaned, ", ")
	}

	s.TestURL = strings.TrimSpace(s.TestURL)
	if !testURLRe.MatchString(s.TestURL) {
		return Settings{}, fmt.Errorf("test_url: must be an http:// or https:// URL")
	}
	if s.TestTimeout < 2 || s.TestTimeout > 120 {
		return Settings{}, fmt.Errorf("test_timeout: must be between 2 and 120")
	}
	if s.TestConcurrency < 1 || s.TestConcurrency > 200 {
		return Settings{}, fmt.Errorf("test_concurrency: must be between 1 and 200")
	}
	if s.AutoTestInterval < 0 || s.AutoTestInterval > 10080 {
		return Settings{}, fmt.Errorf("auto_test_interval: must be between 0 and 10080")
	}

	return s, nil
}

// ParseGoMemLimitBytes converts strings like "64MiB" or "384MiB" into bytes for debug.SetMemoryLimit.
func ParseGoMemLimitBytes(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || !gomemlimitRe.MatchString(s) {
		return 0, false
	}
	mult := int64(1)
	numStr := s
	for _, unit := range []struct {
		suf string
		val int64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"B", 1},
	} {
		if strings.HasSuffix(s, unit.suf) {
			mult = unit.val
			numStr = strings.TrimSuffix(s, unit.suf)
			break
		}
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n * mult, true
}

type Store struct {
	db *db.Database
}

func NewStore(database *db.Database) *Store {
	return &Store{db: database}
}

func (st *Store) Load() Settings {
	stored, err := st.db.GetSettings()
	if err != nil {
		return Default()
	}
	filtered := make(map[string]any, len(stored))
	for k, v := range stored {
		if _, ok := knownFields[k]; ok {
			filtered[k] = v
		}
	}
	s, err := Validate(filtered)
	if err == nil {
		return s
	}
	// Drop individually invalid stored settings gracefully instead of failing startup.
	good := make(map[string]any)
	for k, v := range filtered {
		if _, e := Validate(map[string]any{k: v}); e == nil {
			good[k] = v
		}
	}
	if s2, e2 := Validate(good); e2 == nil {
		return s2
	}
	return Default()
}

func (st *Store) EnsureInitialized() (Settings, error) {
	s := st.Load()
	if s.ProxyPassword == "" {
		pw := GeneratePassword(20)
		if err := st.db.SetSettings(map[string]any{"proxy_password": pw}); err != nil {
			return s, err
		}
		s = st.Load()
	}
	return s, nil
}

func (st *Store) Update(changes map[string]any) (Settings, []string, error) {
	var unknown []string
	for k := range changes {
		if _, ok := knownFields[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return Settings{}, nil, fmt.Errorf("unknown settings: %s", strings.Join(unknown, ", "))
	}
	for k, v := range changes {
		if v == nil {
			return Settings{}, nil, fmt.Errorf("%s: value must not be null", k)
		}
	}

	current := st.Load()
	merged := current.ToMap()
	for k, v := range changes {
		merged[k] = v
	}
	updated, err := Validate(merged)
	if err != nil {
		return Settings{}, nil, err
	}
	if updated.ProxyPassword == "" {
		return Settings{}, nil, fmt.Errorf("proxy_password must not be empty")
	}

	oldMap := current.ToMap()
	newMap := updated.ToMap()
	toSave := make(map[string]any)
	var changed []string
	for k := range changes {
		oldJSON, _ := json.Marshal(oldMap[k])
		newJSON, _ := json.Marshal(newMap[k])
		if string(oldJSON) != string(newJSON) {
			toSave[k] = newMap[k]
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	if len(toSave) > 0 {
		if err := st.db.SetSettings(toSave); err != nil {
			return Settings{}, nil, err
		}
	}
	return updated, changed, nil
}

func (st *Store) UIPasswordHash() string {
	stored, err := st.db.GetSettings()
	if err != nil {
		return ""
	}
	if s, ok := stored[UIPasswordKey].(string); ok {
		return s
	}
	return ""
}

func (st *Store) SetUIPasswordHash(hash string) error {
	if hash != "" {
		return st.db.SetSettings(map[string]any{UIPasswordKey: hash})
	}
	return st.db.DeleteSetting(UIPasswordKey)
}
