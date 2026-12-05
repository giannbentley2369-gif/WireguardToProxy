package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
)

const (
	SessionCookie      = "wgproxy_session"
	SessionMaxAge      = 30 * 24 * 3600
	CSRFHeader         = "X-Requested-With"
	CSRFValue          = "wgproxy"
	LoginFailureLimit  = 5
	LoginFailureWindow = 60 * time.Second
	scryptN            = 1 << 14
	scryptR            = 8
	scryptP            = 1
	scryptKeyLen       = 32
)

var SecurityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "DENY",
	"Referrer-Policy":         "no-referrer",
}

func b64Encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func b64Decode(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "="))
}

func HashPassword(password string, salt []byte) (string, error) {
	if salt == nil {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
	}
	dk, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s", scryptN, scryptR, scryptP, b64Encode(salt), b64Encode(dk)), nil
}

func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, err1 := strconv.Atoi(parts[1])
	r, err2 := strconv.Atoi(parts[2])
	p, err3 := strconv.Atoi(parts[3])
	salt, err4 := b64Decode(parts[4])
	expected, err5 := b64Decode(parts[5])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || len(expected) == 0 {
		return false
	}
	actual, err := scrypt.Key([]byte(password), salt, n, r, p, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func LoadOrCreateSecret(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if decoded, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(decoded) >= 32 {
			return decoded, nil
		}
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(secret)), 0o600); err != nil {
		return nil, err
	}
	return secret, nil
}

func HostName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(value, "[") {
		if end := strings.IndexByte(value, ']'); end >= 0 {
			return value[1:end]
		}
		return value
	}
	if strings.Count(value, ":") == 1 {
		idx := strings.LastIndexByte(value, ':')
		return value[:idx]
	}
	return value
}

func ClientKey(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if addr.Is4In6() {
		return addr.Unmap().String()
	}
	if addr.Is6() {
		if pfx, err := addr.Prefix(64); err == nil {
			return pfx.Masked().String()
		}
	}
	return addr.String()
}

type LoginThrottledError struct {
	RetryAfter int
}

func (e *LoginThrottledError) Error() string {
	return fmt.Sprintf("Too many failed login attempts; try again in %d s", e.RetryAfter)
}

type LoginRateLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxClients int
	attempts   map[string][]time.Time
}

func NewLoginRateLimiter(limit int, window time.Duration) *LoginRateLimiter {
	return &LoginRateLimiter{
		limit:      limit,
		window:     window,
		maxClients: 4096,
		attempts:   make(map[string][]time.Time),
	}
}

func (l *LoginRateLimiter) recentLocked(key string, now time.Time) []time.Time {
	list := l.attempts[key]
	cutoff := now.Add(-l.window)
	idx := 0
	for idx < len(list) && !list[idx].After(cutoff) {
		idx++
	}
	if idx > 0 {
		list = append([]time.Time{}, list[idx:]...)
		if len(list) == 0 {
			delete(l.attempts, key)
		} else {
			l.attempts[key] = list
		}
	}
	return list
}

func (l *LoginRateLimiter) Acquire(key string) (time.Time, int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	list := l.recentLocked(key, now)
	if len(list) >= l.limit {
		wait := int(math.Ceil(list[0].Add(l.window).Sub(now).Seconds()))
		if wait < 1 {
			wait = 1
		}
		return time.Time{}, wait, false
	}
	if _, exists := l.attempts[key]; !exists && len(l.attempts) >= l.maxClients {
		for k := range l.attempts {
			if len(l.recentLocked(k, now)) == 0 {
				continue
			}
			delete(l.attempts, k)
			if len(l.attempts) < l.maxClients {
				break
			}
		}
	}
	l.attempts[key] = append(list, now)
	return now, 0, true
}

func (l *LoginRateLimiter) Release(key string, token time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.attempts[key]
	for i, t := range list {
		if t.Equal(token) {
			list = append(list[:i], list[i+1:]...)
			if len(list) == 0 {
				delete(l.attempts, key)
			} else {
				l.attempts[key] = list
			}
			return
		}
	}
}

type Auth struct {
	store    *settings.Store
	secret   []byte
	username string
	envHash  string
	limiter  *LoginRateLimiter

	mu          sync.Mutex
	verifiedKey string
	verifiedEnc string
	failures    []time.Time
}

func NewAuth(store *settings.Store, secret []byte, username, envPassword string) (*Auth, error) {
	if username == "" {
		username = config.DefaultWebUIUsername
	}
	var envHash string
	if envPassword != "" {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte("wgproxy env password salt"))
		salt := mac.Sum(nil)[:16]
		var err error
		envHash, err = HashPassword(envPassword, salt)
		if err != nil {
			return nil, err
		}
	}
	return &Auth{
		store:    store,
		secret:   secret,
		username: username,
		envHash:  envHash,
		limiter:  NewLoginRateLimiter(LoginFailureLimit, LoginFailureWindow),
	}, nil
}

func (a *Auth) ManagedByEnv() bool { return a.envHash != "" }
func (a *Auth) Username() string   { return a.username }

func (a *Auth) passwordHash() string {
	if a.envHash != "" {
		return a.envHash
	}
	return a.store.UIPasswordHash()
}

func (a *Auth) Enabled() bool {
	return a.passwordHash() != ""
}

func (a *Auth) SetPassword(password string) error {
	a.mu.Lock()
	a.verifiedKey = ""
	a.verifiedEnc = ""
	a.mu.Unlock()
	if password == "" {
		return a.store.SetUIPasswordHash("")
	}
	h, err := HashPassword(password, nil)
	if err != nil {
		return err
	}
	return a.store.SetUIPasswordHash(h)
}

func (a *Auth) checkPassword(password string) bool {
	encoded := a.passwordHash()
	if encoded == "" {
		return true
	}
	sum := sha256.Sum256([]byte(password))
	key := hex.EncodeToString(sum[:])

	a.mu.Lock()
	if a.verifiedKey == key && a.verifiedEnc == encoded {
		a.mu.Unlock()
		return true
	}
	a.mu.Unlock()

	if VerifyPassword(password, encoded) {
		a.mu.Lock()
		a.verifiedKey = key
		a.verifiedEnc = encoded
		a.mu.Unlock()
		return true
	}
	return false
}

func (a *Auth) CheckCredentials(username, password string) bool {
	passOK := a.checkPassword(password)
	if !a.ManagedByEnv() {
		return passOK
	}
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(a.username)) == 1
	return passOK && userOK
}

func (a *Auth) Login(clientAddr, username, password string) (bool, error) {
	key := ClientKey(clientAddr)
	token, retryAfter, ok := a.limiter.Acquire(key)
	if !ok {
		return false, &LoginThrottledError{RetryAfter: retryAfter}
	}
	if a.CheckCredentials(username, password) {
		a.limiter.Release(key, token)
		return true, nil
	}
	delay := a.recordFailureAndDelay()
	if delay > 0 {
		time.Sleep(delay)
	}
	return false, nil
}

func (a *Auth) recordFailureAndDelay() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-300 * time.Second)
	kept := a.failures[:0]
	for _, t := range a.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	a.failures = kept
	recent := len(a.failures)
	if len(a.failures) >= 100 {
		a.failures = append(a.failures[1:], now)
	} else {
		a.failures = append(a.failures, now)
	}
	if recent < 3 {
		return 0
	}
	sec := 0.5 * float64(recent-2)
	if sec > 10.0 {
		sec = 10.0
	}
	return time.Duration(sec * float64(time.Second))
}

func (a *Auth) fingerprint() string {
	mat := a.passwordHash()
	if a.ManagedByEnv() {
		mat = a.username + "\x00" + mat
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(mat))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (a *Auth) sign(payload string) string {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *Auth) IssueSession() string {
	raw, _ := json.Marshal(map[string]any{
		"iat": time.Now().Unix(),
		"fp":  a.fingerprint(),
	})
	payload := b64Encode(raw)
	return payload + "." + a.sign(payload)
}

func (a *Auth) SessionValid(token string) bool {
	idx := strings.LastIndexByte(token, '.')
	if idx <= 0 {
		return false
	}
	payload, sig := token[:idx], token[idx+1:]
	expectedSig := a.sign(payload)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expectedSig)) != 1 {
		return false
	}
	raw, err := b64Decode(payload)
	if err != nil {
		return false
	}
	var data struct {
		IAT int64  `json:"iat"`
		FP  string `json:"fp"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return false
	}
	if time.Now().Unix()-data.IAT > SessionMaxAge {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(data.FP), []byte(a.fingerprint())) == 1
}

func (a *Auth) BasicValid(header, clientAddr string) (bool, error) {
	if len(header) < 6 || !strings.EqualFold(header[:6], "basic ") {
		return false, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return false, nil
	}
	text := string(decoded)
	username, password, found := strings.Cut(text, ":")
	if !found {
		return false, nil
	}
	return a.Login(clientAddr, username, password)
}

func (a *Auth) SetCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    a.IssueSession(),
		Path:     "/",
		MaxAge:   SessionMaxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func isPublicPath(path string) bool {
	switch path {
	case "/healthz", "/login", "/api/auth/login", "/favicon.ico":
		return true
	}
	return strings.HasPrefix(path, "/static/")
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

func writeJSONError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}

func Middleware(cfg config.AppConfig, auth *Auth, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range SecurityHeaders {
			w.Header().Set(k, v)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		host := HostName(r.Host)
		if _, ok := cfg.AllowedHosts[host]; !ok {
			http.Error(w, "Invalid Host header", http.StatusBadRequest)
			return
		}

		method := strings.ToUpper(r.Method)
		if !isSafeMethod(method) {
			if origin := r.Header.Get("Origin"); origin != "" && origin != "null" {
				u, err := url.Parse(origin)
				if err != nil {
					writeJSONError(w, http.StatusForbidden, "Cross-origin request blocked")
					return
				}
				if _, ok := cfg.AllowedHosts[HostName(u.Host)]; !ok {
					writeJSONError(w, http.StatusForbidden, "Cross-origin request blocked")
					return
				}
			}
			if !strings.EqualFold(r.Header.Get(CSRFHeader), CSRFValue) {
				writeJSONError(w, http.StatusForbidden, "Missing X-Requested-With: wgproxy header")
				return
			}
		}

		path := r.URL.Path
		if !isPublicPath(path) && auth.Enabled() {
			authed := false
			if c, err := r.Cookie(SessionCookie); err == nil && auth.SessionValid(c.Value) {
				authed = true
			}
			if !authed {
				ok, err := auth.BasicValid(r.Header.Get("Authorization"), r.RemoteAddr)
				if err != nil {
					if te, isThrottle := err.(*LoginThrottledError); isThrottle {
						w.Header().Set("Retry-After", strconv.Itoa(te.RetryAfter))
						writeJSONError(w, http.StatusTooManyRequests, te.Error())
						return
					}
				}
				authed = ok
			}
			if !authed {
				if strings.HasPrefix(path, "/api/") || !isSafeMethod(method) {
					writeJSONError(w, http.StatusUnauthorized, "Authentication required")
					return
				}
				http.Redirect(w, r, "/login?next="+url.QueryEscape(path), http.StatusSeeOther)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
