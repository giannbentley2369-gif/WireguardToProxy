package importer

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/ports"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/wgconf"
)

const (
	MaxUploadBytes     = 20 * 1024 * 1024
	MaxZipEntries      = 2000
	MaxZipUncompressed = 50 * 1024 * 1024
	MaxNameLength      = 64
)

var (
	unsafeNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	multiDashRe  = regexp.MustCompile(`-{2,}`)
)

type UploadError struct{ Msg string }

func (e *UploadError) Error() string { return e.Msg }

type Candidate struct {
	Source   string
	NameHint string
	Text     string
	Error    string
}

type Outcome struct {
	Source   string   `json:"source"`
	Status   string   `json:"status"` // "added" | "error"
	Name     *string  `json:"name"`
	ProxyID  *int64   `json:"proxy_id"`
	Port     *int     `json:"port"`
	Warnings []string `json:"warnings"`
	Error    *string  `json:"error"`
}

func errOutcome(source, msg string) Outcome {
	return Outcome{
		Source:   source,
		Status:   "error",
		Warnings: []string{},
		Error:    &msg,
	}
}

func SanitizeName(raw string) string {
	name := unsafeNameRe.ReplaceAllString(strings.TrimSpace(raw), "-")
	name = multiDashRe.ReplaceAllString(name, "-")
	name = strings.Trim(name, "-.")
	if len(name) > MaxNameLength {
		name = name[:MaxNameLength]
	}
	name = strings.TrimRight(name, "-.")
	if name == "" {
		return "wg"
	}
	return name
}

func UniqueName(base string, existingLower map[string]struct{}) string {
	if _, ok := existingLower[strings.ToLower(base)]; !ok {
		return base
	}
	for counter := 2; ; counter++ {
		suffix := fmt.Sprintf("-%d", counter)
		prefix := base
		if len(prefix) > MaxNameLength-len(suffix) {
			prefix = prefix[:MaxNameLength-len(suffix)]
		}
		cand := prefix + suffix
		if _, ok := existingLower[strings.ToLower(cand)]; !ok {
			return cand
		}
	}
}

func NameFromFilename(filename string) string {
	clean := strings.ReplaceAll(filename, "\\", "/")
	base := path.Base(clean)
	if len(base) >= 5 && strings.EqualFold(base[len(base)-5:], ".conf") {
		base = base[:len(base)-5]
	}
	return SanitizeName(base)
}

func decodeUTF8(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", &UploadError{Msg: "not a UTF-8 text file"}
	}
	return strings.TrimPrefix(string(data), "\ufeff"), nil
}

func CandidatesFromUpload(filename string, data []byte) ([]Candidate, error) {
	if strings.HasSuffix(strings.ToLower(filename), ".zip") || bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return candidatesFromZip(filename, data)
	}
	if len(data) > wgconf.MaxConfSize {
		return []Candidate{{Source: filename, NameHint: NameFromFilename(filename), Error: "file is larger than 64 KiB"}}, nil
	}
	text, err := decodeUTF8(data)
	if err != nil {
		return []Candidate{{Source: filename, NameHint: NameFromFilename(filename), Error: err.Error()}}, nil
	}
	return []Candidate{{Source: filename, NameHint: NameFromFilename(filename), Text: text}}, nil
}

func candidatesFromZip(filename string, data []byte) ([]Candidate, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, &UploadError{Msg: fmt.Sprintf("%s: not a valid zip archive", filename)}
	}
	var files []*zip.File
	for _, f := range zr.File {
		if !f.FileInfo().IsDir() {
			files = append(files, f)
		}
	}
	if len(files) > MaxZipEntries {
		return nil, &UploadError{Msg: fmt.Sprintf("%s: too many files in the archive (limit %d)", filename, MaxZipEntries)}
	}
	var candidates []Candidate
	var total uint64
	for _, f := range files {
		clean := strings.ReplaceAll(f.Name, "\\", "/")
		base := path.Base(clean)
		if !strings.HasSuffix(strings.ToLower(base), ".conf") || strings.HasPrefix(base, ".") || strings.Contains("/"+clean+"/", "/__MACOSX/") {
			continue
		}
		source := filename + "/" + f.Name
		if f.UncompressedSize64 > wgconf.MaxConfSize {
			candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Error: "file is larger than 64 KiB"})
			continue
		}
		total += f.UncompressedSize64
		if total > MaxZipUncompressed {
			return nil, &UploadError{Msg: fmt.Sprintf("%s: archive expands to more than %d MiB", filename, MaxZipUncompressed/(1<<20))}
		}
		rc, err := f.Open()
		if err != nil {
			candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Error: fmt.Sprintf("cannot extract: %v", err)})
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, wgconf.MaxConfSize+1))
		_ = rc.Close()
		if err != nil {
			candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Error: fmt.Sprintf("cannot extract: %v", err)})
			continue
		}
		if len(raw) > wgconf.MaxConfSize {
			candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Error: "file is larger than 64 KiB"})
			continue
		}
		text, err := decodeUTF8(raw)
		if err != nil {
			candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Error: err.Error()})
			continue
		}
		candidates = append(candidates, Candidate{Source: source, NameHint: NameFromFilename(base), Text: text})
	}
	if len(candidates) == 0 {
		return nil, &UploadError{Msg: fmt.Sprintf("%s: the archive contains no .conf files", filename)}
	}
	return candidates, nil
}

type Importer struct {
	db           *db.Database
	store        *settings.Store
	webUIPort    int
	listenHost   string
	runningPorts func() map[int]struct{}
}

func New(database *db.Database, store *settings.Store, webUIPort int, listenHost string, runningPorts func() map[int]struct{}) *Importer {
	if runningPorts == nil {
		runningPorts = func() map[int]struct{} { return nil }
	}
	return &Importer{
		db:           database,
		store:        store,
		webUIPort:    webUIPort,
		listenHost:   listenHost,
		runningPorts: runningPorts,
	}
}

func (imp *Importer) ImportCandidates(candidates []Candidate, enable bool) []Outcome {
	outcomes := make([]Outcome, len(candidates))
	cfg := imp.store.Load()
	alloc, err := ports.NewAllocator(
		cfg.PortRangeStart,
		cfg.PortRangeEnd,
		ports.ReservedPorts(imp.webUIPort, cfg.UpstreamHost, cfg.UpstreamPort),
		ports.PortProbe(imp.listenHost),
	)
	if err != nil {
		for i, c := range candidates {
			outcomes[i] = errOutcome(c.Source, err.Error())
		}
		return outcomes
	}

	for i, c := range candidates {
		if c.Error != "" {
			outcomes[i] = errOutcome(c.Source, c.Error)
			continue
		}
		parsed, err := wgconf.ParseWireGuardConf(c.Text)
		if err != nil {
			outcomes[i] = errOutcome(c.Source, err.Error())
			continue
		}
		outcomes[i] = imp.insertOne(c, parsed, alloc, enable)
	}
	return outcomes
}

func (imp *Importer) insertOne(c Candidate, conf *wgconf.WireGuardConfig, alloc *ports.Allocator, enable bool) Outcome {
	rows, err := imp.db.ListProxies()
	if err != nil {
		return errOutcome(c.Source, err.Error())
	}
	peerKeys := make(map[string]struct{}, len(conf.Peers))
	peerSlice := make([]string, 0, len(conf.Peers))
	for _, k := range conf.PeerPublicKeys() {
		peerKeys[k] = struct{}{}
		peerSlice = append(peerSlice, k)
	}
	sort.Strings(peerSlice)

	var sameKey []db.ProxyRow
	existingLower := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		existingLower[strings.ToLower(r.Name)] = struct{}{}
		if r.PrivateKey == conf.PrivateKey {
			sameKey = append(sameKey, r)
			rPeers := r.PeerKeySet()
			for pk := range peerKeys {
				if _, match := rPeers[pk]; match {
					return errOutcome(
						c.Source,
						fmt.Sprintf("duplicate of '%s' (same private key and server): two sessions would conflict", r.Name),
					)
				}
			}
		}
	}

	warnings := make([]string, 0, len(conf.Warnings)+1)
	warnings = append(warnings, conf.Warnings...)
	if len(sameKey) > 0 {
		var names []string
		for idx, r := range sameKey {
			if idx >= 3 {
				break
			}
			names = append(names, r.Name)
		}
		others := strings.Join(names, ", ")
		if len(sameKey) > 3 {
			others += "..."
		}
		warnings = append(warnings, fmt.Sprintf("shares its private key with %s; fine for providers that issue one key per device", others))
	}

	name := UniqueName(SanitizeName(c.NameHint), existingLower)
	used, err := imp.db.UsedPorts()
	if err != nil {
		return errOutcome(c.Source, err.Error())
	}
	for p := range imp.runningPorts() {
		used[p] = struct{}{}
	}
	port, err := alloc.Allocate(used)
	if err != nil {
		return errOutcome(c.Source, err.Error())
	}
	id, err := imp.db.InsertProxy(db.InsertProxyParams{
		Name:       name,
		ConfText:   strings.TrimPrefix(c.Text, "\ufeff"),
		PrivateKey: conf.PrivateKey,
		PeerKeys:   strings.Join(peerSlice, " "),
		Endpoint:   conf.PrimaryEndpoint(),
		Port:       port,
		Enabled:    enable,
	})
	if err != nil {
		return errOutcome(c.Source, err.Error())
	}
	return Outcome{
		Source:   c.Source,
		Status:   "added",
		Name:     &name,
		ProxyID:  &id,
		Port:     &port,
		Warnings: warnings,
	}
}
