package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

const (
	LoopbackV4           = "127.0.0.1"
	LoopbackV6           = "::1"
	DefaultListenHost    = "127.0.0.1"
	DefaultWebUIUsername = "admin"
	MinPasswordLength    = 8
	MaxPasswordLength    = 256
)

var defaultAllowedHosts = []string{"127.0.0.1", "localhost", "::1"}

type ConfigError struct {
	Msg string
}

func (e *ConfigError) Error() string { return e.Msg }

func IsWildcard(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	return err == nil && addr.IsUnspecified()
}

func IsLoopback(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err == nil {
		return addr.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

func ParseListenHost(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if strings.Contains(raw, "%") {
		return "", fmt.Errorf("must not include an IPv6 zone index such as %%eth0")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("must be an IP address such as 127.0.0.1 or 0.0.0.0")
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("must not include an IPv6 zone index such as %%eth0")
	}
	return addr.String(), nil
}

func ParsePublicHost(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "%") {
		return "", fmt.Errorf("must not include an IPv6 zone index such as %%eth0")
	}
	lastLabel := raw
	if idx := strings.LastIndexByte(raw, '.'); idx >= 0 {
		lastLabel = raw[idx+1:]
	}
	allDigits := len(lastLabel) > 0
	for _, r := range lastLabel {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if wgconf.IsHostname(raw) && !allDigits {
		return strings.ToLower(raw), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("must be an IP address or host name (no scheme, no port)")
	}
	if addr.IsUnspecified() {
		return "", fmt.Errorf("must be a reachable address, not the wildcard %s", addr.String())
	}
	return addr.String(), nil
}

func ConnectHost(listenHost string) string {
	if !IsWildcard(listenHost) {
		return listenHost
	}
	addr, err := netip.ParseAddr(listenHost)
	if err == nil && addr.Is6() {
		return LoopbackV6
	}
	return LoopbackV4
}

func URLHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func ExportHost(publicHost, listenHost, requestHost string) string {
	if publicHost != "" && !IsWildcard(publicHost) {
		return publicHost
	}
	if !IsWildcard(listenHost) {
		return listenHost
	}
	if reached, err := ParsePublicHost(requestHost); err == nil && reached != "" {
		return reached
	}
	return ConnectHost(listenHost)
}

type AppConfig struct {
	DataDir       string
	WebUIPort     int
	LogLevel      string
	AllowedHosts  map[string]struct{}
	ListenHost    string
	PublicHost    string
	WebUIUsername string
	WebUIPassword string
	DirectDomains []string
}

func (c AppConfig) DBPath() string     { return filepath.Join(c.DataDir, "wgproxy.db") }
func (c AppConfig) EngineDir() string  { return filepath.Join(c.DataDir, "engine") }
func (c AppConfig) SecretPath() string { return filepath.Join(c.DataDir, "secret.key") }
func (c AppConfig) ConnectHost() string {
	return ConnectHost(c.ListenHost)
}

func FromEnv(lookup func(string) string) (AppConfig, error) {
	if lookup == nil {
		lookup = os.Getenv
	}
	rawPort := lookup("WGPROXY_WEBUI_PORT")
	if rawPort == "" {
		rawPort = "8080"
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		return AppConfig{}, &ConfigError{Msg: fmt.Sprintf("WGPROXY_WEBUI_PORT must be a number, got %q", rawPort)}
	}
	if port < 1 || port > 65535 {
		return AppConfig{}, &ConfigError{Msg: fmt.Sprintf("WGPROXY_WEBUI_PORT out of range: %d", port)}
	}

	rawListen := strings.TrimSpace(lookup("WGPROXY_LISTEN_HOST"))
	if rawListen == "" {
		rawListen = DefaultListenHost
	}
	listenHost, err := ParseListenHost(rawListen)
	if err != nil {
		return AppConfig{}, &ConfigError{Msg: fmt.Sprintf("WGPROXY_LISTEN_HOST %v, got %q", err, rawListen)}
	}

	rawPublic := lookup("WGPROXY_PUBLIC_HOST")
	publicHost, err := ParsePublicHost(rawPublic)
	if err != nil {
		return AppConfig{}, &ConfigError{Msg: fmt.Sprintf("WGPROXY_PUBLIC_HOST %v, got %q", err, rawPublic)}
	}

	username := strings.TrimSpace(lookup("WGPROXY_WEBUI_USERNAME"))
	if username == "" {
		username = DefaultWebUIUsername
	}
	if len(username) > 64 || strings.Contains(username, ":") || hasSpaceOrNonPrint(username) {
		return AppConfig{}, &ConfigError{Msg: "WGPROXY_WEBUI_USERNAME must be at most 64 characters, without ':' or spaces"}
	}

	password := lookup("WGPROXY_WEBUI_PASSWORD")
	if password != "" && (len(password) < MinPasswordLength || len(password) > MaxPasswordLength) {
		return AppConfig{}, &ConfigError{
			Msg: fmt.Sprintf("WGPROXY_WEBUI_PASSWORD must be %d to %d characters long", MinPasswordLength, MaxPasswordLength),
		}
	}

	allowed := make(map[string]struct{}, len(defaultAllowedHosts)+4)
	for _, h := range defaultAllowedHosts {
		allowed[h] = struct{}{}
	}
	for _, h := range strings.Split(lookup("WGPROXY_ALLOWED_HOSTS"), ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			allowed[h] = struct{}{}
		}
	}
	if !IsWildcard(listenHost) {
		allowed[strings.ToLower(listenHost)] = struct{}{}
	}

	dataDir := lookup("WGPROXY_DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}

	logLevel := strings.ToUpper(strings.TrimSpace(lookup("WGPROXY_LOG_LEVEL")))
	if logLevel == "" {
		logLevel = "INFO"
	}

	var directDomains []string
	for _, d := range strings.Split(lookup("WGPROXY_DIRECT_DOMAINS"), ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			directDomains = append(directDomains, d)
		}
	}

	return AppConfig{
		DataDir:       dataDir,
		WebUIPort:     port,
		LogLevel:      logLevel,
		AllowedHosts:  allowed,
		ListenHost:    listenHost,
		PublicHost:    publicHost,
		WebUIUsername: username,
		WebUIPassword: password,
		DirectDomains: directDomains,
	}, nil
}

func hasSpaceOrNonPrint(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return true
		}
	}
	return false
}
