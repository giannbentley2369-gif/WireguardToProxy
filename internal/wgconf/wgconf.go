package wgconf

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const MaxConfSize = 64 * 1024

var (
	hostnamePartRe = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
	ignoredIfKeys  = map[string]struct{}{
		"listenport": {},
		"fwmark":     {},
		"table":      {},
		"preup":      {},
		"postup":     {},
		"predown":    {},
		"postdown":   {},
		"saveconfig": {},
	}
)

type ConfParseError struct {
	Msg string
}

func (e *ConfParseError) Error() string { return e.Msg }

func parseErr(format string, args ...any) error {
	return &ConfParseError{Msg: fmt.Sprintf(format, args...)}
}

func IsIP(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	return err == nil && addr.Zone() == ""
}

func IsHostname(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > 253 || IsIP(value) {
		return false
	}
	parts := strings.Split(value, ".")
	for _, p := range parts {
		if !hostnamePartRe.MatchString(p) {
			return false
		}
	}
	return true
}

type Peer struct {
	PublicKey           string
	EndpointHost        string
	EndpointPort        int
	AllowedIPs          []string
	PresharedKey        *string
	PersistentKeepalive *int // nil = unset, 0 = explicitly off
}

func (p Peer) Endpoint() string {
	host := p.EndpointHost
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, p.EndpointPort)
}

func (p Peer) EndpointIsDomain() bool {
	return !IsIP(p.EndpointHost)
}

type WireGuardConfig struct {
	PrivateKey string
	Addresses  []string
	Peers      []Peer
	DNS        []string
	MTU        *int
	Warnings   []string
}

func (c *WireGuardConfig) IPVersions() []int {
	var local4, local6, route4, route6 bool
	for _, raw := range c.Addresses {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			if pfx.Addr().Is4() {
				local4 = true
			} else if pfx.Addr().Is6() {
				local6 = true
			}
		}
	}
	for _, peer := range c.Peers {
		for _, raw := range peer.AllowedIPs {
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				if pfx.Addr().Is4() {
					route4 = true
				} else if pfx.Addr().Is6() {
					route6 = true
				}
			}
		}
	}
	var out []int
	if local4 && route4 {
		out = append(out, 4)
	}
	if local6 && route6 {
		out = append(out, 6)
	}
	return out
}

func (c *WireGuardConfig) HasIPv4() bool {
	for _, v := range c.IPVersions() {
		if v == 4 {
			return true
		}
	}
	return false
}

func (c *WireGuardConfig) HasIPv6() bool {
	for _, v := range c.IPVersions() {
		if v == 6 {
			return true
		}
	}
	return false
}

func (c *WireGuardConfig) PeerPublicKeys() []string {
	keys := make([]string, 0, len(c.Peers))
	for _, p := range c.Peers {
		keys = append(keys, p.PublicKey)
	}
	return keys
}

func (c *WireGuardConfig) PrimaryEndpoint() string {
	if len(c.Peers) == 0 {
		return ""
	}
	return c.Peers[0].Endpoint()
}

func (c *WireGuardConfig) Summary() map[string]any {
	peers := make([]map[string]any, 0, len(c.Peers))
	for _, p := range c.Peers {
		var keepalive any
		if p.PersistentKeepalive != nil {
			keepalive = *p.PersistentKeepalive
		}
		peers = append(peers, map[string]any{
			"public_key":           p.PublicKey,
			"endpoint":             p.Endpoint(),
			"endpoint_is_domain":   p.EndpointIsDomain(),
			"allowed_ips":          append([]string{}, p.AllowedIPs...),
			"persistent_keepalive": keepalive,
			"has_preshared_key":    p.PresharedKey != nil,
		})
	}
	var mtu any
	if c.MTU != nil {
		mtu = *c.MTU
	}
	versions := c.IPVersions()
	sort.Ints(versions)
	return map[string]any{
		"addresses":   append([]string{}, c.Addresses...),
		"dns":         append([]string{}, c.DNS...),
		"mtu":         mtu,
		"ip_versions": versions,
		"peers":       peers,
		"warnings":    append([]string{}, c.Warnings...),
	}
}

func splitList(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func dedupe(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func parseKey(value, key string, lineno int) (string, error) {
	value = strings.TrimSpace(value)
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return "", parseErr("line %d: %s is not valid base64", lineno, key)
	}
	if len(raw) != 32 {
		return "", parseErr("line %d: %s must decode to 32 bytes, got %d", lineno, key, len(raw))
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func parseAddress(item string, lineno int) (string, error) {
	if pfx, err := netip.ParsePrefix(item); err == nil && pfx.Addr().Zone() == "" {
		return pfx.String(), nil
	}
	if addr, err := netip.ParseAddr(item); err == nil && addr.Zone() == "" {
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		return netip.PrefixFrom(addr, bits).String(), nil
	}
	return "", parseErr("line %d: invalid Address %q", lineno, item)
}

func parseAllowedIP(item string, lineno int) (string, error) {
	if pfx, err := netip.ParsePrefix(item); err == nil && pfx.Addr().Zone() == "" {
		return pfx.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(item); err == nil && addr.Zone() == "" {
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		return netip.PrefixFrom(addr, bits).String(), nil
	}
	return "", parseErr("line %d: invalid AllowedIPs entry %q", lineno, item)
}

func parseEndpoint(value string, lineno int) (string, int, error) {
	value = strings.TrimSpace(value)
	var host, portText string
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end == -1 || !strings.HasPrefix(value[end+1:], ":") {
			return "", 0, parseErr("line %d: invalid Endpoint %q", lineno, value)
		}
		rawHost := value[1:end]
		portText = value[end+2:]
		addr, err := netip.ParseAddr(rawHost)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", 0, parseErr("line %d: invalid IPv6 address in Endpoint %q", lineno, value)
		}
		host = addr.String()
	} else {
		if strings.Count(value, ":") != 1 {
			return "", 0, parseErr("line %d: Endpoint must be host:port (write IPv6 as [address]:port), got %q", lineno, value)
		}
		idx := strings.IndexByte(value, ':')
		rawHost := strings.TrimSpace(value[:idx])
		portText = value[idx+1:]
		if addr, err := netip.ParseAddr(rawHost); err == nil && addr.Zone() == "" {
			host = addr.String()
		} else {
			trimmed := strings.TrimRight(rawHost, ".")
			if IsHostname(trimmed) {
				host = strings.ToLower(trimmed)
			} else {
				return "", 0, parseErr("line %d: invalid Endpoint host %q", lineno, rawHost)
			}
		}
	}
	port, err := strconv.Atoi(strings.TrimSpace(portText))
	if err != nil {
		return "", 0, parseErr("line %d: invalid Endpoint port %q", lineno, portText)
	}
	if port < 1 || port > 65535 {
		return "", 0, parseErr("line %d: Endpoint port out of range: %d", lineno, port)
	}
	return host, port, nil
}

func parseIntRange(value, key string, lineno, low, high int) (int, error) {
	num, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, parseErr("line %d: %s must be a number, got %q", lineno, key, value)
	}
	if num < low || num > high {
		return 0, parseErr("line %d: %s must be between %d and %d, got %d", lineno, key, low, high, num)
	}
	return num, nil
}

type rawInterface struct {
	privateKey *string
	addresses  []string
	dns        []string
	mtu        *int
}

type rawPeer struct {
	line         int
	publicKey    *string
	presharedKey *string
	endpointHost string
	endpointPort int
	hasEndpoint  bool
	allowedIPs   []string
	keepalive    *int
}

func ParseWireGuardConf(text string) (*WireGuardConfig, error) {
	if len(text) > MaxConfSize {
		return nil, parseErr("file is larger than %d KiB", MaxConfSize/1024)
	}
	text = strings.TrimPrefix(text, "\ufeff")

	var iface *rawInterface
	var peers []*rawPeer
	var warnings []string
	section := ""

	lines := strings.Split(text, "\n")
	for idx, rawLine := range lines {
		lineno := idx + 1
		line := rawLine
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				if iface != nil {
					return nil, parseErr("line %d: duplicate [Interface] section", lineno)
				}
				iface = &rawInterface{}
				section = "interface"
			case "peer":
				peers = append(peers, &rawPeer{line: lineno})
				section = "peer"
			default:
				warnings = append(warnings, fmt.Sprintf("line %d: unknown section %s ignored", lineno, line))
				section = "unknown"
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, parseErr("line %d: expected 'Key = Value', got %q", lineno, line)
		}
		key := strings.TrimSpace(line[:eq])
		value := strings.TrimSpace(line[eq+1:])
		if section == "" {
			return nil, parseErr("line %d: %q appears before any section", lineno, key)
		}
		if value == "" {
			return nil, parseErr("line %d: %s has an empty value", lineno, key)
		}
		lkey := strings.ToLower(key)
		switch section {
		case "interface":
			switch lkey {
			case "privatekey":
				if iface.privateKey != nil {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				k, err := parseKey(value, key, lineno)
				if err != nil {
					return nil, err
				}
				iface.privateKey = &k
			case "address":
				for _, item := range splitList(value) {
					addr, err := parseAddress(item, lineno)
					if err != nil {
						return nil, err
					}
					iface.addresses = append(iface.addresses, addr)
				}
			case "dns":
				for _, item := range splitList(value) {
					if addr, err := netip.ParseAddr(item); err == nil && addr.Zone() == "" {
						iface.dns = append(iface.dns, addr.String())
					} else {
						warnings = append(warnings, fmt.Sprintf("line %d: DNS search domain %q ignored", lineno, item))
					}
				}
			case "mtu":
				if iface.mtu != nil {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				m, err := parseIntRange(value, key, lineno, 576, 65535)
				if err != nil {
					return nil, err
				}
				iface.mtu = &m
			default:
				if _, ignored := ignoredIfKeys[lkey]; ignored {
					warnings = append(warnings, fmt.Sprintf("line %d: %s is a wg-quick host setting and is ignored", lineno, key))
				} else {
					warnings = append(warnings, fmt.Sprintf("line %d: unknown [Interface] key %q ignored", lineno, key))
				}
			}
		case "peer":
			cur := peers[len(peers)-1]
			switch lkey {
			case "publickey":
				if cur.publicKey != nil {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				k, err := parseKey(value, key, lineno)
				if err != nil {
					return nil, err
				}
				cur.publicKey = &k
			case "presharedkey":
				if cur.presharedKey != nil {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				k, err := parseKey(value, key, lineno)
				if err != nil {
					return nil, err
				}
				cur.presharedKey = &k
			case "endpoint":
				if cur.hasEndpoint {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				h, p, err := parseEndpoint(value, lineno)
				if err != nil {
					return nil, err
				}
				cur.endpointHost, cur.endpointPort, cur.hasEndpoint = h, p, true
			case "allowedips":
				for _, item := range splitList(value) {
					aip, err := parseAllowedIP(item, lineno)
					if err != nil {
						return nil, err
					}
					cur.allowedIPs = append(cur.allowedIPs, aip)
				}
			case "persistentkeepalive":
				if cur.keepalive != nil {
					return nil, parseErr("line %d: %s is specified more than once", lineno, key)
				}
				var ka int
				if strings.EqualFold(strings.TrimSpace(value), "off") {
					ka = 0
				} else {
					var err error
					ka, err = parseIntRange(value, key, lineno, 0, 65535)
					if err != nil {
						return nil, err
					}
				}
				cur.keepalive = &ka
			default:
				warnings = append(warnings, fmt.Sprintf("line %d: unknown [Peer] key %q ignored", lineno, key))
			}
		}
	}

	if iface == nil {
		return nil, parseErr("missing [Interface] section")
	}
	if iface.privateKey == nil {
		return nil, parseErr("[Interface] has no PrivateKey")
	}
	if len(iface.addresses) == 0 {
		return nil, parseErr("[Interface] has no Address")
	}
	if len(peers) == 0 {
		return nil, parseErr("missing [Peer] section")
	}

	seenKeys := make(map[string]struct{}, len(peers))
	parsedPeers := make([]Peer, 0, len(peers))
	for _, p := range peers {
		where := fmt.Sprintf("[Peer] at line %d", p.line)
		if p.publicKey == nil {
			return nil, parseErr("%s has no PublicKey", where)
		}
		if !p.hasEndpoint {
			return nil, parseErr("%s has no Endpoint (a client tunnel needs a server address)", where)
		}
		if len(p.allowedIPs) == 0 {
			return nil, parseErr("%s has no AllowedIPs", where)
		}
		if _, dup := seenKeys[*p.publicKey]; dup {
			return nil, parseErr("the same peer PublicKey appears more than once")
		}
		seenKeys[*p.publicKey] = struct{}{}
		parsedPeers = append(parsedPeers, Peer{
			PublicKey:           *p.publicKey,
			EndpointHost:        p.endpointHost,
			EndpointPort:        p.endpointPort,
			AllowedIPs:          dedupe(p.allowedIPs),
			PresharedKey:        p.presharedKey,
			PersistentKeepalive: p.keepalive,
		})
	}

	cfg := &WireGuardConfig{
		PrivateKey: *iface.privateKey,
		Addresses:  dedupe(iface.addresses),
		Peers:      parsedPeers,
		DNS:        dedupe(iface.dns),
		MTU:        iface.mtu,
		Warnings:   warnings,
	}
	if len(cfg.IPVersions()) == 0 {
		return nil, parseErr("no usable IP family: the Address family must also be covered by the peer's AllowedIPs")
	}
	return cfg, nil
}
