package web

import (
	"archive/zip"
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/importer"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/logs"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/netstack"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/ports"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/security"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/tester"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/upstream"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

const Version = "0.2.0"

//go:embed static/* templates/*
var assetsFS embed.FS

type Services struct {
	Cfg      config.AppConfig
	DB       *db.Database
	Store    *settings.Store
	Hub      *logs.Hub
	Upstream *upstream.Monitor
	Engine   *netstack.Engine
	Tester   *tester.Tester
	Importer *importer.Importer
	Auth     *security.Auth

	bgCancel context.CancelFunc
	bgDone   chan struct{}
}

func BuildServices(cfg config.AppConfig) (*Services, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	database, err := db.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	store := settings.NewStore(database)
	if _, err := store.EnsureInitialized(); err != nil {
		_ = database.Close()
		return nil, err
	}
	hub := logs.NewHub(1500, 30.0, 300.0)

	var eng *netstack.Engine
	mon := upstream.NewMonitor(store, func() {
		if eng != nil {
			eng.RequestApply(false)
		}
	})

	bridge := netstack.UpstreamBridge{
		Probe:   mon.Probe,
		Resolve: upstream.ResolveHost,
		DialTCP: func(ctx context.Context, host string, port int, user, pass, target string) (net.Conn, error) {
			return upstream.DialTCP(ctx, upstream.Config{Host: host, Port: port, Username: user, Password: pass}, target)
		},
		DialUDP: func(ctx context.Context, host string, port int, user, pass, target string) (net.Conn, error) {
			return upstream.DialConnectedUDP(ctx, upstream.Config{Host: host, Port: port, Username: user, Password: pass}, target)
		},
		DialRelay: func(ctx context.Context, host string, port int, user, pass string) (netstack.UDPPacketRelay, error) {
			return upstream.DialUDPAssociate(ctx, upstream.Config{Host: host, Port: port, Username: user, Password: pass})
		},
	}

	eng = netstack.NewEngine(cfg, database, store, hub, bridge)
	tst := tester.New(database, store, hub, cfg.ConnectHost(), Version)
	imp := importer.New(database, store, cfg.WebUIPort, cfg.ListenHost, eng.RunningPorts)

	secret, err := security.LoadOrCreateSecret(cfg.SecretPath())
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	auth, err := security.NewAuth(store, secret, cfg.WebUIUsername, cfg.WebUIPassword)
	if err != nil {
		_ = database.Close()
		return nil, err
	}

	return &Services{
		Cfg:      cfg,
		DB:       database,
		Store:    store,
		Hub:      hub,
		Upstream: mon,
		Engine:   eng,
		Tester:   tst,
		Importer: imp,
		Auth:     auth,
	}, nil
}

func (s *Services) StartBackground() {
	s.Engine.Start()
	ctx, cancel := context.WithCancel(context.Background())
	s.bgCancel = cancel
	s.bgDone = make(chan struct{})

	go func() {
		defer close(s.bgDone)
		go s.Upstream.Run(ctx)
		go s.Tester.AutoLoop(ctx)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.Hub.FlushSuppressed()
			}
		}
	}()
}

func (s *Services) Shutdown() {
	if s.bgCancel != nil {
		s.bgCancel()
		<-s.bgDone
	}
	s.Tester.Shutdown()
	s.Engine.Shutdown()
	_ = s.DB.Close()
}

func (s *Services) ExportHost(hostHeader string) string {
	pub := s.Cfg.PublicHost
	if pub == "" {
		pub = s.Store.Load().PublicHost
	}
	return config.ExportHost(pub, s.Cfg.ListenHost, security.HostName(hostHeader))
}

type Server struct {
	Svc       *Services
	templates map[string]*template.Template
	handler   http.Handler
}

func NewServer(svc *Services) (*Server, error) {
	pages := []string{"dashboard", "add", "logs", "settings", "login"}
	tmpls := make(map[string]*template.Template, len(pages))
	for _, p := range pages {
		t, err := template.ParseFS(assetsFS, "templates/base.html", "templates/"+p+".html")
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", p, err)
		}
		tmpls[p] = t
	}

	srv := &Server{
		Svc:       svc,
		templates: tmpls,
	}

	mux := http.NewServeMux()
	staticSub, _ := fs.Sub(assetsFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := assetsFS.ReadFile("static/favicon.svg")
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("GET /healthz", srv.handleHealthz)

	// HTML Pages
	mux.HandleFunc("GET /{$}", srv.pageHandler("dashboard", "Dashboard"))
	mux.HandleFunc("GET /add", srv.pageHandler("add", "Add configs"))
	mux.HandleFunc("GET /logs", srv.pageHandler("logs", "Engine & logs"))
	mux.HandleFunc("GET /settings", srv.pageHandler("settings", "Settings"))
	mux.HandleFunc("GET /login", srv.handleLoginPage)

	// JSON API
	mux.HandleFunc("GET /api/status", srv.handleGetStatus)
	mux.HandleFunc("GET /api/proxies", srv.handleListProxies)
	mux.HandleFunc("POST /api/proxies/import", srv.handleImportFiles)
	mux.HandleFunc("POST /api/proxies/paste", srv.handlePasteConfig)
	mux.HandleFunc("POST /api/proxies/bulk", srv.handleBulkAction)
	mux.HandleFunc("GET /api/proxies/{id}", srv.handleGetProxy)
	mux.HandleFunc("PATCH /api/proxies/{id}", srv.handleUpdateProxy)
	mux.HandleFunc("DELETE /api/proxies/{id}", srv.handleDeleteProxy)
	mux.HandleFunc("POST /api/proxies/{id}/test", srv.handleTestProxy)
	mux.HandleFunc("GET /api/proxies/{id}/conf", srv.handleDownloadConf)
	mux.HandleFunc("GET /api/backup.zip", srv.handleBackupZip)
	mux.HandleFunc("POST /api/tests", srv.handleStartTests)
	mux.HandleFunc("GET /api/tests/current", srv.handleCurrentTest)
	mux.HandleFunc("GET /api/export", srv.handleExport)
	mux.HandleFunc("GET /api/engine", srv.handleEngineStatus)
	mux.HandleFunc("POST /api/engine/restart", srv.handleRestartEngine)
	mux.HandleFunc("GET /api/logs", srv.handleRecentLogs)
	mux.HandleFunc("GET /api/logs/stream", srv.handleStreamLogs)
	mux.HandleFunc("GET /api/settings", srv.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", srv.handlePutSettings)
	mux.HandleFunc("POST /api/settings/ui-password", srv.handleSetUIPassword)
	mux.HandleFunc("POST /api/settings/proxy-password/regenerate", srv.handleRegenerateProxyPassword)
	mux.HandleFunc("POST /api/upstream/test", srv.handleTestUpstream)
	mux.HandleFunc("POST /api/auth/login", srv.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", srv.handleAuthLogout)

	srv.handler = security.Middleware(svc.Cfg, svc.Auth, mux)
	return srv, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

func readJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024))
	return dec.Decode(dst)
}

type pageData struct {
	Page             string
	Title            string
	Version          string
	AuthEnabled      bool
	ListenHost       string
	ExportHost       string
	NextURL          string
	UsernameRequired bool
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, page, title, nextURL string) {
	t := s.templates[page]
	data := pageData{
		Page:             page,
		Title:            title,
		Version:          Version,
		AuthEnabled:      s.Svc.Auth.Enabled(),
		ListenHost:       s.Svc.Cfg.ListenHost,
		ExportHost:       config.URLHost(s.Svc.ExportHost(r.Host)),
		NextURL:          nextURL,
		UsernameRequired: s.Svc.Auth.ManagedByEnv(),
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) pageHandler(page, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.renderPage(w, r, page, title, "")
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if !s.Svc.Auth.Enabled() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	s.renderPage(w, r, "login", "Log in", next)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"engine": s.Svc.Engine.State(),
	})
}

func proxyView(row db.ProxyRow, runtimeState string, hasRuntime bool) map[string]any {
	var rt any
	if hasRuntime {
		rt = runtimeState
	}
	var status string
	if !row.Enabled {
		status = "disabled"
	} else if row.EngineError != nil && *row.EngineError != "" {
		status = "error"
	} else if !hasRuntime {
		status = "pending"
	} else if runtimeState != "running" && runtimeState != "standby" {
		status = runtimeState
	} else {
		status = row.Status
	}

	return map[string]any{
		"id":           row.ID,
		"name":         row.Name,
		"port":         row.Port,
		"enabled":      row.Enabled,
		"status":       status,
		"runtime":      rt,
		"check_status": row.Status,
		"endpoint":     row.Endpoint,
		"exit_ip":      row.ExitIP,
		"country":      row.Country,
		"country_code": row.CountryCode,
		"city":         row.City,
		"latency_ms":   row.LatencyMS,
		"check_error":  row.CheckError,
		"checked_at":   row.CheckedAt,
		"engine_error": row.EngineError,
		"notice":       row.Notice,
		"shard":        row.Shard,
		"created_at":   row.CreatedAt,
		"updated_at":   row.UpdatedAt,
	}
}

func (s *Server) handleGetStatus(w http.ResponseWriter, r *http.Request) {
	st := s.Svc.Store.Load()
	rows, err := s.Svc.DB.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	states := s.Svc.Engine.ProxyStates()
	var enabledCount, okCount, deadCount, errCount int
	for _, row := range rows {
		rt, ok := states[row.ID]
		v := proxyView(row, rt, ok)
		if row.Enabled {
			enabledCount++
		}
		switch v["status"].(string) {
		case "ok":
			okCount++
		case "dead":
			deadCount++
		case "error", "failed", "backoff":
			errCount++
		}
	}

	upSnap := s.Svc.Upstream.Snapshot()
	upSnap["configured"] = st.UpstreamEnabled()

	writeJSON(w, http.StatusOK, map[string]any{
		"version":      Version,
		"listen_host":  s.Svc.Cfg.ListenHost,
		"export_host":  s.Svc.ExportHost(r.Host),
		"auth_enabled": s.Svc.Auth.Enabled(),
		"engine":       s.Svc.Engine.Snapshot(),
		"upstream":     upSnap,
		"test":         s.Svc.Tester.Snapshot(),
		"credentials": map[string]string{
			"username": st.ProxyUsername,
			"password": st.ProxyPassword,
		},
		"counts": map[string]int{
			"total":   len(rows),
			"enabled": enabledCount,
			"ok":      okCount,
			"dead":    deadCount,
			"errors":  errCount,
		},
	})
}

func (s *Server) handleListProxies(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.Svc.DB.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	states := s.Svc.Engine.ProxyStates()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		rt, ok := states[row.ID]
		out = append(out, proxyView(row, rt, ok))
	}
	writeJSON(w, http.StatusOK, out)
}

func parseID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) requireProxy(w http.ResponseWriter, r *http.Request) (*db.ProxyRow, bool) {
	id, ok := parseID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "Proxy not found")
		return nil, false
	}
	row, err := s.Svc.DB.GetProxy(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if row == nil {
		writeErr(w, http.StatusNotFound, "Proxy not found")
		return nil, false
	}
	return row, true
}

func (s *Server) handleGetProxy(w http.ResponseWriter, r *http.Request) {
	row, ok := s.requireProxy(w, r)
	if !ok {
		return
	}
	states := s.Svc.Engine.ProxyStates()
	rt, has := states[row.ID]
	view := proxyView(*row, rt, has)
	if parsed, err := wgconf.ParseWireGuardConf(row.ConfText); err == nil {
		view["config"] = parsed.Summary()
	} else {
		view["config"] = map[string]string{"error": err.Error()}
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleImportFiles(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(importer.MaxUploadBytes*4))
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	enable := true
	if v := r.FormValue("enable"); v != "" {
		enable = v == "true" || v == "1" || v == "on"
	}

	var candidates []importer.Candidate
	var failures []importer.Outcome

	files := r.MultipartForm.File["files"]
	for _, fh := range files {
		name := fh.Filename
		if name == "" {
			name = "upload.conf"
		}
		f, err := fh.Open()
		if err != nil {
			msg := err.Error()
			failures = append(failures, importer.Outcome{Source: name, Status: "error", Warnings: []string{}, Error: &msg})
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, importer.MaxUploadBytes+1))
		_ = f.Close()
		if err != nil {
			msg := err.Error()
			failures = append(failures, importer.Outcome{Source: name, Status: "error", Warnings: []string{}, Error: &msg})
			continue
		}
		if len(data) > importer.MaxUploadBytes {
			msg := fmt.Sprintf("larger than %d MiB", importer.MaxUploadBytes/(1<<20))
			failures = append(failures, importer.Outcome{Source: name, Status: "error", Warnings: []string{}, Error: &msg})
			continue
		}
		cands, err := importer.CandidatesFromUpload(name, data)
		if err != nil {
			msg := err.Error()
			failures = append(failures, importer.Outcome{Source: name, Status: "error", Warnings: []string{}, Error: &msg})
			continue
		}
		candidates = append(candidates, cands...)
	}

	outcomes := append(failures, s.Svc.Importer.ImportCandidates(candidates, enable)...)
	for _, o := range outcomes {
		if o.Status == "added" {
			s.Svc.Engine.RequestApply(false)
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": outcomes})
}

func (s *Server) handlePasteConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		Enable *bool  `json:"enable"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid JSON request")
		return
	}
	if strings.TrimSpace(body.Text) == "" || len(body.Text) > wgconf.MaxConfSize {
		writeErr(w, http.StatusUnprocessableEntity, "text must be between 1 byte and 64 KiB")
		return
	}
	enable := true
	if body.Enable != nil {
		enable = *body.Enable
	}
	hint := "pasted"
	if strings.TrimSpace(body.Name) != "" {
		hint = importer.SanitizeName(body.Name)
	}
	outcomes := s.Svc.Importer.ImportCandidates([]importer.Candidate{
		{Source: "pasted text", NameHint: hint, Text: body.Text},
	}, enable)
	for _, o := range outcomes {
		if o.Status == "added" {
			s.Svc.Engine.RequestApply(false)
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": outcomes})
}

func (s *Server) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	row, ok := s.requireProxy(w, r)
	if !ok {
		return
	}
	var body struct {
		Enabled *bool   `json:"enabled"`
		Name    *string `json:"name"`
		Port    *int    `json:"port"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid JSON request")
		return
	}
	changes := make(map[string]any)
	if body.Name != nil {
		if len(*body.Name) < 1 || len(*body.Name) > 200 {
			writeErr(w, http.StatusUnprocessableEntity, "name must be 1 to 200 characters")
			return
		}
		name := importer.SanitizeName(*body.Name)
		other, err := s.Svc.DB.FindByName(name)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if other != nil && other.ID != row.ID {
			writeErr(w, http.StatusConflict, fmt.Sprintf("The name %q is already used", name))
			return
		}
		if name != row.Name {
			changes["name"] = name
		}
	}
	if body.Port != nil && *body.Port != row.Port {
		st := s.Svc.Store.Load()
		alloc, err := ports.NewAllocator(
			st.PortRangeStart,
			st.PortRangeEnd,
			ports.ReservedPorts(s.Svc.Cfg.WebUIPort, st.UpstreamHost, st.UpstreamPort),
			ports.PortProbe(s.Svc.Cfg.ListenHost),
		)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		taken, _ := s.Svc.DB.UsedPorts()
		for p := range s.Svc.Engine.RunningPorts() {
			taken[p] = struct{}{}
		}
		delete(taken, row.Port)
		if err := alloc.ValidateOverride(*body.Port, taken, row.Port); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		changes["port"] = *body.Port
		changes["notice"] = nil
	}
	if body.Enabled != nil {
		if *body.Enabled != row.Enabled {
			changes["enabled"] = *body.Enabled
		}
		if *body.Enabled && row.EngineError != nil {
			changes["engine_error"] = nil
		}
	}

	if len(changes) > 0 {
		if err := s.Svc.DB.UpdateProxy(row.ID, changes); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.Svc.Engine.RequestApply(false)
	}

	updated, _ := s.Svc.DB.GetProxy(row.ID)
	states := s.Svc.Engine.ProxyStates()
	rt, has := states[updated.ID]
	writeJSON(w, http.StatusOK, proxyView(*updated, rt, has))
}

func (s *Server) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "Proxy not found")
		return
	}
	deleted, err := s.Svc.DB.DeleteProxies([]int64{id})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if deleted == 0 {
		writeErr(w, http.StatusNotFound, "Proxy not found")
		return
	}
	s.Svc.Engine.RequestApply(false)
	writeJSON(w, http.StatusOK, map[string]int64{"deleted": 1})
}

func (s *Server) handleBulkAction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string  `json:"action"`
		IDs    []int64 `json:"ids"`
	}
	if err := readJSON(r, &body); err != nil || len(body.IDs) == 0 {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid bulk request")
		return
	}
	rows, err := s.Svc.DB.GetProxies(body.IDs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}

	if body.Action == "test" {
		job, err := s.Svc.Tester.Start(ids)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"affected": job.Total, "job": job})
		return
	}

	var affected int64
	switch body.Action {
	case "enable":
		affected, err = s.Svc.DB.UpdateProxies(ids, map[string]any{"enabled": true, "engine_error": nil})
	case "disable":
		affected, err = s.Svc.DB.UpdateProxies(ids, map[string]any{"enabled": false})
	case "retry":
		affected, err = s.Svc.DB.UpdateProxies(ids, map[string]any{"engine_error": nil})
	case "delete":
		affected, err = s.Svc.DB.DeleteProxies(ids)
	default:
		writeErr(w, http.StatusUnprocessableEntity, "Unknown bulk action")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Svc.Engine.RequestApply(false)
	writeJSON(w, http.StatusOK, map[string]int64{"affected": affected})
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	row, ok := s.requireProxy(w, r)
	if !ok {
		return
	}
	updated, err := s.Svc.Tester.TestOne(r.Context(), row.ID)
	if err != nil || updated == nil {
		writeErr(w, http.StatusNotFound, "Proxy not found")
		return
	}
	states := s.Svc.Engine.ProxyStates()
	rt, has := states[updated.ID]
	writeJSON(w, http.StatusOK, proxyView(*updated, rt, has))
}

func (s *Server) handleDownloadConf(w http.ResponseWriter, r *http.Request) {
	row, ok := s.requireProxy(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", row.Name+".conf"))
	_, _ = io.WriteString(w, row.ConfText)
}

func (s *Server) handleBackupZip(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.Svc.DB.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, row := range rows {
		f, err := zw.Create(row.Name + ".conf")
		if err == nil {
			_, _ = io.WriteString(f, row.ConfText)
		}
	}
	_ = zw.Close()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="wireguard-configs.zip"`)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleStartTests(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	_ = readJSON(r, &body)
	job, err := s.Svc.Tester.Start(body.IDs)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleCurrentTest(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.Svc.Tester.Snapshot())
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scheme := q.Get("scheme")
	if scheme == "" {
		scheme = "socks5"
	}
	if scheme != "socks5" && scheme != "http" {
		writeErr(w, http.StatusUnprocessableEntity, "scheme must be socks5 or http")
		return
	}
	enabledOnly := q.Get("enabled_only") != "false"
	statusFilter := q.Get("status")
	download := q.Get("download") != "false"

	wantedCountries := make(map[string]struct{})
	for _, c := range strings.Split(q.Get("country"), ",") {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			wantedCountries[c] = struct{}{}
		}
	}
	wantedIDs := make(map[int64]struct{})
	for _, raw := range strings.Split(q.Get("ids"), ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
			wantedIDs[id] = struct{}{}
		}
	}

	st := s.Svc.Store.Load()
	host := s.Svc.ExportHost(r.Host)
	rows, err := s.Svc.DB.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var lines []string
	for _, row := range rows {
		if enabledOnly && !row.Enabled {
			continue
		}
		if statusFilter == "ok" && !(row.Active() && row.Status == "ok") {
			continue
		}
		if len(wantedCountries) > 0 {
			cc := ""
			if row.CountryCode != nil {
				cc = strings.ToUpper(*row.CountryCode)
			}
			cn := ""
			if row.Country != nil {
				cn = strings.ToUpper(*row.Country)
			}
			_, ok1 := wantedCountries[cc]
			_, ok2 := wantedCountries[cn]
			if !ok1 && !ok2 {
				continue
			}
		}
		if len(wantedIDs) > 0 {
			if _, ok := wantedIDs[row.ID]; !ok {
				continue
			}
		}
		lines = append(lines, tester.ProxyURL(scheme, st.ProxyUsername, st.ProxyPassword, host, row.Port))
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if download {
		w.Header().Set("Content-Disposition", `attachment; filename="proxies.txt"`)
	}
	if len(lines) > 0 {
		_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
	}
}

func (s *Server) handleEngineStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.Svc.Engine.Snapshot())
}

func (s *Server) handleRestartEngine(w http.ResponseWriter, _ *http.Request) {
	_ = s.Svc.DB.ClearEngineErrors()
	s.Svc.Engine.RequestApply(true)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRecentLogs(w http.ResponseWriter, r *http.Request) {
	limit := 500
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 5000 {
			limit = n
		}
	}
	src := r.URL.Query().Get("source")
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": s.Svc.Hub.Recent(limit, src),
		"sources": s.Svc.Hub.Sources(),
	})
}

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	var after int64
	if raw := r.Header.Get("Last-Event-Id"); raw != "" {
		after, _ = strconv.ParseInt(raw, 10, 64)
	} else if raw := r.URL.Query().Get("after"); raw != "" {
		after, _ = strconv.ParseInt(raw, 10, 64)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := s.Svc.Hub.Subscribe(256)
	defer s.Svc.Hub.Unsubscribe(ch)

	last := after
	for _, entry := range s.Svc.Hub.Recent(1000, "") {
		if entry.Seq > last {
			last = entry.Seq
			raw, _ := json.Marshal(entry)
			_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", entry.Seq, raw)
		}
	}
	flusher.Flush()

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case entry := <-ch:
			if entry.Seq <= last {
				continue
			}
			last = entry.Seq
			raw, _ := json.Marshal(entry)
			_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", entry.Seq, raw)
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = io.WriteString(w, ": keep-alive\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	out := s.Svc.Store.Load().ToMap()
	out["ui_password_set"] = s.Svc.Auth.Enabled()
	out["ui_password_env"] = s.Svc.Auth.ManagedByEnv()
	if s.Svc.Auth.ManagedByEnv() {
		out["webui_username"] = s.Svc.Auth.Username()
	} else {
		out["webui_username"] = ""
	}
	out["webui_port"] = s.Svc.Cfg.WebUIPort
	out["listen_host"] = s.Svc.Cfg.ListenHost
	out["public_host_env"] = s.Svc.Cfg.PublicHost
	out["export_host"] = s.Svc.ExportHost(r.Host)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid JSON body")
		return
	}
	updated, changed, err := s.Svc.Store.Update(body)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	needEngine := false
	needUpstream := false
	for _, k := range changed {
		if _, ok := settings.EngineKeys[k]; ok {
			needEngine = true
		}
		if k == "upstream_host" || k == "upstream_port" {
			needUpstream = true
		}
	}
	if needEngine {
		s.Svc.Engine.RequestApply(false)
	}
	if needUpstream {
		s.Svc.Upstream.Poke()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": updated,
		"changed":  changed,
	})
}

func (s *Server) handleSetUIPassword(w http.ResponseWriter, r *http.Request) {
	if s.Svc.Auth.ManagedByEnv() {
		writeErr(w, http.StatusConflict, "The WebUI login is set by WGPROXY_WEBUI_PASSWORD; change it there and restart")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid JSON body")
		return
	}
	if body.Password != "" && (len(body.Password) < config.MinPasswordLength || len(body.Password) > config.MaxPasswordLength) {
		writeErr(w, http.StatusUnprocessableEntity, fmt.Sprintf("Use at least %d characters", config.MinPasswordLength))
		return
	}
	if err := s.Svc.Auth.SetPassword(body.Password); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Password != "" {
		s.Svc.Auth.SetCookie(w)
	} else {
		security.ClearCookie(w)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ui_password_set": body.Password != ""})
}

func (s *Server) handleRegenerateProxyPassword(w http.ResponseWriter, _ *http.Request) {
	updated, _, err := s.Svc.Store.Update(map[string]any{"proxy_password": settings.GeneratePassword(20)})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Svc.Engine.RequestApply(false)
	writeJSON(w, http.StatusOK, map[string]string{
		"username": updated.ProxyUsername,
		"password": updated.ProxyPassword,
	})
}

func (s *Server) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	res := s.Svc.Upstream.Diagnose(r.Context())
	s.Svc.Upstream.Poke()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Invalid JSON body")
		return
	}
	if !s.Svc.Auth.Enabled() {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	ok, err := s.Svc.Auth.Login(r.RemoteAddr, body.Username, body.Password)
	if err != nil {
		if te, isT := err.(*security.LoginThrottledError); isT {
			w.Header().Set("Retry-After", strconv.Itoa(te.RetryAfter))
			writeErr(w, http.StatusTooManyRequests, te.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		detail := "Wrong password"
		if s.Svc.Auth.ManagedByEnv() {
			detail = "Wrong user name or password"
		}
		writeErr(w, http.StatusUnauthorized, detail)
		return
	}
	s.Svc.Auth.SetCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, _ *http.Request) {
	security.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
