package tester

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/logs"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/netstack"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/upstream"
)

const (
	ipAPIBatchURL  = "http://ip-api.com/batch?fields=status,message,country,countryCode,city,query"
	ipAPIBatchSize = 100
)

var ipCandidateRe = regexp.MustCompile(`[0-9a-fA-F:.]{3,45}`)

func ProxyURL(scheme, username, password, host string, port int) string {
	return fmt.Sprintf("%s://%s:%s@%s:%d", scheme, url.PathEscape(username), url.PathEscape(password), config.URLHost(host), port)
}

func ExtractIP(text string) string {
	text = strings.TrimSpace(text)
	var candidates []string
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err == nil {
		for _, k := range []string{"ip", "query", "origin", "address"} {
			if v, ok := obj[k]; ok {
				candidates = append(candidates, fmt.Sprintf("%v", v))
			}
		}
	}
	candidates = append(candidates, text)
	candidates = append(candidates, ipCandidateRe.FindAllString(text, -1)...)
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if addr, err := netip.ParseAddr(c); err == nil && addr.Zone() == "" {
			return addr.String()
		}
	}
	return ""
}

type CheckResult struct {
	OK        bool
	ExitIP    string
	LatencyMS *int
	Error     string
}

func randomEphemeralToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "__wgtest_" + hex.EncodeToString(b[:])
}

func CheckProxy(ctx context.Context, proxyID int64, host string, port int, password, testURL string, timeout time.Duration, userAgent string) CheckResult {
	token := randomEphemeralToken()
	netstack.RegisterEphemeralTestToken(token, proxyID)
	defer netstack.UnregisterEphemeralTestToken(token)

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	upCfg := upstream.Config{
		Host:     host,
		Port:     port,
		Username: token,
		Password: password,
	}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return upstream.DialTCP(dctx, upCfg, addr)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}

	started := time.Now()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, testURL, nil)
	if err != nil {
		return CheckResult{OK: false, Error: err.Error()}
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return CheckResult{OK: false, Error: fmt.Sprintf("timed out after %gs", timeout.Seconds())}
		}
		if strings.Contains(err.Error(), "SOCKS5 request refused") {
			return CheckResult{
				OK:    false,
				Error: fmt.Sprintf("no answer through the tunnel: WireGuard handshake or DNS inside the tunnel failed (%v)", err),
			}
		}
		return CheckResult{OK: false, Error: err.Error()}
	}
	defer resp.Body.Close()

	ms := int(time.Since(started).Milliseconds())
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode >= 400 {
		return CheckResult{OK: false, LatencyMS: &ms, Error: fmt.Sprintf("HTTP %d from the test URL", resp.StatusCode)}
	}
	ip := ExtractIP(string(body))
	if ip == "" {
		return CheckResult{OK: false, LatencyMS: &ms, Error: "no IP address found in the test URL response"}
	}
	return CheckResult{OK: true, ExitIP: ip, LatencyMS: &ms}
}

type TestJob struct {
	ID         int     `json:"id"`
	Total      int     `json:"total"`
	StartedAt  string  `json:"started_at"`
	Done       int     `json:"done"`
	OK         int     `json:"ok"`
	Failed     int     `json:"failed"`
	Phase      string  `json:"phase"`
	Running    bool    `json:"running"`
	FinishedAt *string `json:"finished_at"`
	Error      *string `json:"error"`
}

type Tester struct {
	db        *db.Database
	store     *settings.Store
	hub       *logs.Hub
	host      string
	userAgent string

	mu     sync.Mutex
	job    *TestJob
	seq    int
	cancel context.CancelFunc
}

func New(database *db.Database, store *settings.Store, hub *logs.Hub, host, version string) *Tester {
	return &Tester{
		db:        database,
		store:     store,
		hub:       hub,
		host:      host,
		userAgent: "wgproxy/" + version,
	}
}

func (t *Tester) Snapshot() *TestJob {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == nil {
		return nil
	}
	cp := *t.job
	return &cp
}

func (t *Tester) Running() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.job != nil && t.job.Running
}

func (t *Tester) Shutdown() {
	t.mu.Lock()
	cancel := t.cancel
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (t *Tester) Start(ids []int64) (*TestJob, error) {
	t.mu.Lock()
	if t.job != nil && t.job.Running {
		t.mu.Unlock()
		return nil, errors.New("a test run is already in progress")
	}

	allRows, err := t.db.ListProxies()
	if err != nil {
		t.mu.Unlock()
		return nil, err
	}
	var wanted map[int64]struct{}
	if ids != nil {
		wanted = make(map[int64]struct{}, len(ids))
		for _, id := range ids {
			wanted[id] = struct{}{}
		}
	}
	var rows []db.ProxyRow
	for _, r := range allRows {
		if !r.Active() {
			continue
		}
		if wanted != nil {
			if _, ok := wanted[r.ID]; !ok {
				continue
			}
		}
		rows = append(rows, r)
	}

	t.seq++
	job := &TestJob{
		ID:        t.seq,
		Total:     len(rows),
		StartedAt: db.UTCNowISO(),
		Phase:     "testing",
		Running:   true,
	}
	t.job = job
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	cp := *job
	t.mu.Unlock()

	go t.runJob(ctx, job, rows)
	return &cp, nil
}

func (t *Tester) TestOne(ctx context.Context, proxyID int64) (*db.ProxyRow, error) {
	row, err := t.db.GetProxy(proxyID)
	if err != nil || row == nil {
		return row, err
	}
	s := t.store.Load()
	results := t.testRows(ctx, []db.ProxyRow{*row}, s, false)
	t.applyGeo(ctx, results, s)
	runtime.GC()
	debug.FreeOSMemory()
	return t.db.GetProxy(proxyID)
}

func (t *Tester) AutoLoop(ctx context.Context) {
	for {
		interval := t.store.Load().AutoTestInterval
		if interval <= 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(60 * time.Second):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(interval) * time.Minute):
		}
		if t.store.Load().AutoTestInterval > 0 && !t.Running() {
			t.hub.Infof("starting scheduled test of all proxies")
			_, _ = t.Start(nil)
		}
	}
}

func (t *Tester) runJob(ctx context.Context, job *TestJob, rows []db.ProxyRow) {
	s := t.store.Load()
	defer func() {
		fin := db.UTCNowISO()
		t.mu.Lock()
		job.Running = false
		job.Phase = "finished"
		job.FinishedAt = &fin
		okCount, failCount, total := job.OK, job.Failed, job.Total
		t.mu.Unlock()
		t.hub.Infof("test run finished: %d ok, %d failed of %d", okCount, failCount, total)
		runtime.GC()
		debug.FreeOSMemory()
	}()

	results := t.testRows(ctx, rows, s, true)
	if ctx.Err() != nil {
		msg := "cancelled"
		t.mu.Lock()
		job.Error = &msg
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	job.Phase = "geo"
	t.mu.Unlock()
	t.applyGeo(ctx, results, s)
}

func (t *Tester) testRows(ctx context.Context, rows []db.ProxyRow, s settings.Settings, trackJob bool) map[int64]CheckResult {
	conc := s.TestConcurrency
	if conc < 1 {
		conc = 1
	}
	// Cap simultaneous ephemeral tunnel wakes softly during bulk runs so peak RAM stays tiny and provider gateways aren't burst-throttled.
	if len(rows) > 16 && conc > 8 {
		conc = 8
	}
	sem := make(chan struct{}, conc)
	var mu sync.Mutex
	results := make(map[int64]CheckResult, len(rows))

	var wg sync.WaitGroup
	timeout := time.Duration(s.TestTimeout * float64(time.Second))

	for _, row := range rows {
		wg.Add(1)
		go func(r db.ProxyRow) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			res := CheckProxy(ctx, r.ID, t.host, r.Port, s.ProxyPassword, s.TestURL, timeout, t.userAgent)
			if !res.OK && ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case <-time.After(300 * time.Millisecond):
					res = CheckProxy(ctx, r.ID, t.host, r.Port, s.ProxyPassword, s.TestURL, timeout, t.userAgent)
				}
			}
			<-sem

			t.storeResult(r, res)

			mu.Lock()
			results[r.ID] = res
			mu.Unlock()

			if trackJob {
				t.mu.Lock()
				if t.job != nil {
					t.job.Done++
					if res.OK {
						t.job.OK++
					} else {
						t.job.Failed++
					}
				}
				t.mu.Unlock()
			}
		}(row)
	}
	wg.Wait()
	return results
}

func (t *Tester) storeResult(row db.ProxyRow, res CheckResult) {
	status := "dead"
	if res.OK {
		status = "ok"
	}
	var lat any
	if res.LatencyMS != nil {
		lat = *res.LatencyMS
	}
	var checkErr any
	if res.Error != "" {
		checkErr = res.Error
	}
	vals := map[string]any{
		"status":      status,
		"latency_ms":  lat,
		"check_error": checkErr,
		"checked_at":  db.UTCNowISO(),
	}
	if res.OK {
		vals["exit_ip"] = res.ExitIP
		if row.ExitIP == nil || *row.ExitIP != res.ExitIP {
			vals["country"] = nil
			vals["country_code"] = nil
			vals["city"] = nil
		}
	}
	_ = t.db.UpdateProxy(row.ID, vals)
}

func (t *Tester) applyGeo(ctx context.Context, results map[int64]CheckResult, s settings.Settings) {
	ipSet := make(map[string]struct{})
	for _, r := range results {
		if r.OK && r.ExitIP != "" {
			ipSet[r.ExitIP] = struct{}{}
		}
	}
	if len(ipSet) == 0 {
		return
	}
	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	geo, err := lookupGeo(ctx, ips, s, t.userAgent)
	if err != nil {
		t.hub.Warnf("country lookup via ip-api.com failed: %v", err)
		return
	}
	for id, res := range results {
		if !res.OK {
			continue
		}
		if info, ok := geo[res.ExitIP]; ok {
			_ = t.db.UpdateProxy(id, map[string]any{
				"country":      emptyStrNil(info.Country),
				"country_code": emptyStrNil(info.CountryCode),
				"city":         emptyStrNil(info.City),
			})
		}
	}
}

func emptyStrNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

type geoInfo struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	Query       string `json:"query"`
}

func lookupGeo(ctx context.Context, ips []string, s settings.Settings, userAgent string) (map[string]geoInfo, error) {
	tr := &http.Transport{DisableKeepAlives: true}
	if s.GeoViaUpstream && s.UpstreamEnabled() {
		upCfg := upstream.Config{
			Host:     s.UpstreamHost,
			Port:     s.UpstreamPort,
			Username: s.UpstreamUsername,
			Password: s.UpstreamPassword,
		}
		tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return upstream.DialTCP(dctx, upCfg, addr)
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	out := make(map[string]geoInfo, len(ips))
	for start := 0; start < len(ips); start += ipAPIBatchSize {
		end := start + ipAPIBatchSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		payload := make([]map[string]string, len(chunk))
		for i, ip := range chunk {
			payload[i] = map[string]string{"query": ip}
		}
		rawBody, _ := json.Marshal(payload)

		for attempt := 0; attempt < 2; attempt++ {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, ipAPIBatchURL, bytes.NewReader(rawBody))
			if err != nil {
				return out, err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", userAgent)

			resp, err := client.Do(req)
			if err != nil {
				return out, err
			}
			if resp.StatusCode == http.StatusTooManyRequests && attempt == 0 {
				ttl, _ := strconv.Atoi(resp.Header.Get("X-Ttl"))
				_ = resp.Body.Close()
				if ttl <= 0 || ttl > 60 {
					ttl = 60
				}
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(time.Duration(ttl) * time.Second):
				}
				continue
			}
			if resp.StatusCode >= 400 {
				_ = resp.Body.Close()
				return out, fmt.Errorf("HTTP %d from ip-api.com", resp.StatusCode)
			}
			var items []geoInfo
			err = json.NewDecoder(resp.Body).Decode(&items)
			rl := resp.Header.Get("X-Rl")
			ttlStr := resp.Header.Get("X-Ttl")
			_ = resp.Body.Close()
			if err != nil {
				return out, err
			}
			for _, it := range items {
				if it.Status == "success" && it.Query != "" {
					out[it.Query] = it
				}
			}
			if rl == "0" && end < len(ips) {
				ttl, _ := strconv.Atoi(ttlStr)
				if ttl <= 0 || ttl > 60 {
					ttl = 60
				}
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(time.Duration(ttl) * time.Second):
				}
			}
			break
		}
	}
	return out, nil
}
