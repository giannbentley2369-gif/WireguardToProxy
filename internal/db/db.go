package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const SchemaVersion = 1

const schemaSQL = `
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proxies (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    conf_text    TEXT    NOT NULL,
    private_key  TEXT    NOT NULL,
    peer_keys    TEXT    NOT NULL,
    endpoint     TEXT    NOT NULL,
    port         INTEGER NOT NULL UNIQUE,
    enabled      INTEGER NOT NULL DEFAULT 1,
    shard        INTEGER,
    engine_error TEXT,
    notice       TEXT,
    status       TEXT    NOT NULL DEFAULT 'unknown',
    exit_ip      TEXT,
    country      TEXT,
    country_code TEXT,
    city         TEXT,
    latency_ms   INTEGER,
    check_error  TEXT,
    checked_at   TEXT,
    created_at   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS proxies_private_key ON proxies (private_key);
`

func UTCNowISO() string {
	return time.Now().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

type ProxyRow struct {
	ID          int64
	Name        string
	ConfText    string
	PrivateKey  string
	PeerKeys    string
	Endpoint    string
	Port        int
	Enabled     bool
	Shard       *int
	EngineError *string
	Notice      *string
	Status      string
	ExitIP      *string
	Country     *string
	CountryCode *string
	City        *string
	LatencyMS   *int
	CheckError  *string
	CheckedAt   *string
	CreatedAt   string
	UpdatedAt   string
}

func (r ProxyRow) Active() bool {
	return r.Enabled && (r.EngineError == nil || *r.EngineError == "")
}

func (r ProxyRow) PeerKeySet() map[string]struct{} {
	out := make(map[string]struct{})
	for _, k := range strings.Fields(r.PeerKeys) {
		out[k] = struct{}{}
	}
	return out
}

type Database struct {
	mu   sync.Mutex
	conn *sql.DB
}

func Open(path string) (*Database, error) {
	dsn := fmt.Sprintf("file:%s?_busy_timeout=10000&_journal_mode=WAL&_synchronous=NORMAL&cache_size=-256", path)
	conn, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	if _, err := conn.Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-256;"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Exec(schemaSQL); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Exec("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)", fmt.Sprintf("%d", SchemaVersion)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Database{conn: conn}, nil
}

func (d *Database) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn.Close()
}

func (d *Database) GetSettings() (map[string]any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query("SELECT key, value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]any)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		var parsed any
		if err := json.Unmarshal([]byte(v), &parsed); err == nil {
			out[k] = parsed
		}
	}
	return out, rows.Err()
}

func (d *Database) SetSettings(values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for k, v := range values {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := stmt.Exec(k, string(raw)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *Database) DeleteSetting(key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec("DELETE FROM settings WHERE key = ?", key)
	return err
}

const proxyCols = `id, name, conf_text, private_key, peer_keys, endpoint, port, enabled, shard,
engine_error, notice, status, exit_ip, country, country_code, city, latency_ms, check_error, checked_at, created_at, updated_at`

func scanProxy(scanner interface{ Scan(dest ...any) error }) (ProxyRow, error) {
	var r ProxyRow
	var enabled int
	var shard, latency sql.NullInt64
	var engErr, notice, exitIP, country, cc, city, checkErr, checkedAt sql.NullString
	err := scanner.Scan(
		&r.ID, &r.Name, &r.ConfText, &r.PrivateKey, &r.PeerKeys, &r.Endpoint, &r.Port, &enabled, &shard,
		&engErr, &notice, &r.Status, &exitIP, &country, &cc, &city, &latency, &checkErr, &checkedAt, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return r, err
	}
	r.Enabled = enabled != 0
	if shard.Valid {
		v := int(shard.Int64)
		r.Shard = &v
	}
	if latency.Valid {
		v := int(latency.Int64)
		r.LatencyMS = &v
	}
	if engErr.Valid {
		r.EngineError = &engErr.String
	}
	if notice.Valid {
		r.Notice = &notice.String
	}
	if exitIP.Valid {
		r.ExitIP = &exitIP.String
	}
	if country.Valid {
		r.Country = &country.String
	}
	if cc.Valid {
		r.CountryCode = &cc.String
	}
	if city.Valid {
		r.City = &city.String
	}
	if checkErr.Valid {
		r.CheckError = &checkErr.String
	}
	if checkedAt.Valid {
		r.CheckedAt = &checkedAt.String
	}
	return r, nil
}

func (d *Database) ListProxies() ([]ProxyRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query("SELECT " + proxyCols + " FROM proxies ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProxyRow
	for rows.Next() {
		r, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListProxyMeta returns lightweight proxy metadata without loading full conf_text when not needed,
// though ListProxies is already tiny (~40 KB for 100 rows).

func (d *Database) GetProxy(id int64) (*ProxyRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.conn.QueryRow("SELECT "+proxyCols+" FROM proxies WHERE id = ?", id)
	r, err := scanProxy(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (d *Database) GetProxies(ids []int64) ([]ProxyRow, error) {
	wanted := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		wanted[id] = struct{}{}
	}
	all, err := d.ListProxies()
	if err != nil {
		return nil, err
	}
	var out []ProxyRow
	for _, r := range all {
		if _, ok := wanted[r.ID]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func (d *Database) FindByName(name string) (*ProxyRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.conn.QueryRow("SELECT "+proxyCols+" FROM proxies WHERE name = ? COLLATE NOCASE", name)
	r, err := scanProxy(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

type InsertProxyParams struct {
	Name       string
	ConfText   string
	PrivateKey string
	PeerKeys   string
	Endpoint   string
	Port       int
	Enabled    bool
}

func (d *Database) InsertProxy(p InsertProxyParams) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := UTCNowISO()
	en := 0
	if p.Enabled {
		en = 1
	}
	res, err := d.conn.Exec(
		`INSERT INTO proxies (name, conf_text, private_key, peer_keys, endpoint, port, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.ConfText, p.PrivateKey, p.PeerKeys, p.Endpoint, p.Port, en, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

var updatableColumns = map[string]struct{}{
	"name": {}, "conf_text": {}, "private_key": {}, "peer_keys": {}, "endpoint": {},
	"port": {}, "enabled": {}, "shard": {}, "engine_error": {}, "notice": {},
	"status": {}, "exit_ip": {}, "country": {}, "country_code": {}, "city": {},
	"latency_ms": {}, "check_error": {}, "checked_at": {},
}

func (d *Database) UpdateProxy(id int64, values map[string]any) error {
	_, err := d.UpdateProxies([]int64{id}, values)
	return err
}

func (d *Database) UpdateProxies(ids []int64, values map[string]any) (int64, error) {
	if len(ids) == 0 || len(values) == 0 {
		return 0, nil
	}
	setClauses := make([]string, 0, len(values)+1)
	args := make([]any, 0, len(values)+1+len(ids))
	for k, v := range values {
		if _, ok := updatableColumns[k]; !ok {
			return 0, fmt.Errorf("unknown proxy field: %s", k)
		}
		setClauses = append(setClauses, k+" = ?")
		if b, isBool := v.(bool); isBool {
			if b {
				args = append(args, 1)
			} else {
				args = append(args, 0)
			}
		} else {
			args = append(args, v)
		}
	}
	setClauses = append(setClauses, "updated_at = ?")
	args = append(args, UTCNowISO())

	placeholders := make([]string, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := fmt.Sprintf("UPDATE proxies SET %s WHERE id IN (%s)", strings.Join(setClauses, ", "), strings.Join(placeholders, ", "))

	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *Database) DeleteProxies(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec("DELETE FROM proxies WHERE id IN ("+strings.Join(placeholders, ", ")+")", args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *Database) UsedPorts() (map[int]struct{}, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query("SELECT port FROM proxies")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int]struct{})
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out[p] = struct{}{}
	}
	return out, rows.Err()
}

func (d *Database) ClearEngineErrors() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec("UPDATE proxies SET engine_error = NULL WHERE engine_error IS NOT NULL")
	return err
}
