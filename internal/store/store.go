// Package store persists everything in SQLite (WAL mode): AS cases, prefixes,
// options, scans, observations, results and schedules.
// The file can be read with any sqlite3 client.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS asns(
  asn INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS prefixes(
  asn INTEGER NOT NULL, cidr TEXT NOT NULL, source TEXT NOT NULL, added INTEGER NOT NULL,
  PRIMARY KEY(asn, cidr));
CREATE TABLE IF NOT EXISTS settings(
  scope TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(scope, key));
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, asn INTEGER NOT NULL, status TEXT NOT NULL,
  trigger TEXT NOT NULL, egress TEXT NOT NULL DEFAULT '', params TEXT NOT NULL,
  total INTEGER NOT NULL DEFAULT 0, pass INTEGER NOT NULL DEFAULT 1, cursor INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL, started INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0,
  stats TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS runs_asn ON runs(asn, id);
CREATE TABLE IF NOT EXISTS obs(
  run_id INTEGER NOT NULL, ip TEXT NOT NULL, probe TEXT NOT NULL, state TEXT NOT NULL,
  ttl INTEGER NOT NULL DEFAULT 0, win INTEGER NOT NULL DEFAULT 0, rtt_us INTEGER NOT NULL DEFAULT 0,
  opts TEXT NOT NULL DEFAULT '', src TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL,
  PRIMARY KEY(run_id, ip, probe)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS results(
  run_id INTEGER NOT NULL, ip TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL,
  PRIMARY KEY(run_id, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS schedules(
  id INTEGER PRIMARY KEY AUTOINCREMENT, asn INTEGER NOT NULL, spec TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, last INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

type Store struct{ DB *sql.DB }

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{DB: db}, nil
}

func (s *Store) Close() error { return s.DB.Close() }

func now() int64 { return time.Now().Unix() }

// ---------- AS ----------

type AS struct {
	ASN      int
	Name     string
	Created  int64
	Prefixes int
}

func (s *Store) AddAS(asn int, name string) error {
	_, err := s.DB.Exec(`INSERT INTO asns(asn,name,created) VALUES(?,?,?)`, asn, name, now())
	if err != nil {
		if s.HasAS(asn) {
			return fmt.Errorf("AS%d already exists", asn)
		}
		return err
	}
	return nil
}

func (s *Store) HasAS(asn int) bool {
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM asns WHERE asn=?`, asn).Scan(&n)
	return n > 0
}

func (s *Store) DelAS(asn int) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM obs WHERE run_id IN (SELECT id FROM runs WHERE asn=?)`,
		`DELETE FROM results WHERE run_id IN (SELECT id FROM runs WHERE asn=?)`,
		`DELETE FROM runs WHERE asn=?`,
		`DELETE FROM schedules WHERE asn=?`,
		`DELETE FROM prefixes WHERE asn=?`,
		`DELETE FROM settings WHERE scope=?`,
		`DELETE FROM asns WHERE asn=?`,
	} {
		arg := any(asn)
		if q == `DELETE FROM settings WHERE scope=?` {
			arg = fmt.Sprintf("AS%d", asn)
		}
		if _, err := tx.Exec(q, arg); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Compact returns freed pages to the filesystem after large deletions.
func (s *Store) Compact() {
	s.DB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	s.DB.Exec(`VACUUM`)
}

func (s *Store) ListAS() ([]AS, error) {
	rows, err := s.DB.Query(`SELECT a.asn, a.name, a.created, (SELECT COUNT(*) FROM prefixes p WHERE p.asn=a.asn)
		FROM asns a ORDER BY a.asn`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AS
	for rows.Next() {
		var a AS
		if err := rows.Scan(&a.ASN, &a.Name, &a.Created, &a.Prefixes); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------- prefixes ----------

type Prefix struct {
	CIDR, Source string
	Added        int64
}

func (s *Store) Prefixes(asn int) ([]Prefix, error) {
	rows, err := s.DB.Query(`SELECT cidr, source, added FROM prefixes WHERE asn=?`, asn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Prefix
	for rows.Next() {
		var p Prefix
		if err := rows.Scan(&p.CIDR, &p.Source, &p.Added); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddPrefix inserts; if it already exists nothing changes and it returns false.
func (s *Store) AddPrefix(asn int, cidr, source string) (bool, error) {
	r, err := s.DB.Exec(`INSERT OR IGNORE INTO prefixes(asn,cidr,source,added) VALUES(?,?,?,?)`, asn, cidr, source, now())
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

func (s *Store) SetPrefixSource(asn int, cidr, source string) error {
	_, err := s.DB.Exec(`UPDATE prefixes SET source=? WHERE asn=? AND cidr=?`, source, asn, cidr)
	return err
}

func (s *Store) DelPrefix(asn int, cidr string) (bool, error) {
	r, err := s.DB.Exec(`DELETE FROM prefixes WHERE asn=? AND cidr=?`, asn, cidr)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

// ---------- options ----------

func (s *Store) Setting(scope, key string) (string, bool) {
	var v string
	err := s.DB.QueryRow(`SELECT value FROM settings WHERE scope=? AND key=?`, scope, key).Scan(&v)
	return v, err == nil
}

func (s *Store) SetSetting(scope, key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO settings(scope,key,value) VALUES(?,?,?)
		ON CONFLICT(scope,key) DO UPDATE SET value=excluded.value`, scope, key, value)
	return err
}

func (s *Store) UnsetSetting(scope, key string) error {
	_, err := s.DB.Exec(`DELETE FROM settings WHERE scope=? AND key=?`, scope, key)
	return err
}

func (s *Store) KV(key, def string) string {
	var v string
	if err := s.DB.QueryRow(`SELECT value FROM kv WHERE key=?`, key).Scan(&v); err != nil {
		return def
	}
	return v
}

func (s *Store) SetKV(key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---------- scans ----------

type Run struct {
	ID       int64
	ASN      int
	Status   string // queued | running | done | stopped | failed
	Trigger  string // manual | schedule
	Egress   string
	Params   string
	Total    int64
	Pass     int
	Cursor   int64
	Created  int64
	Started  int64
	Finished int64
	Stats    string
	Error    string
}

const runCols = `id,asn,status,trigger,egress,params,total,pass,cursor,created,started,finished,stats,error`

func scanRun(sc interface{ Scan(...any) error }) (Run, error) {
	var r Run
	err := sc.Scan(&r.ID, &r.ASN, &r.Status, &r.Trigger, &r.Egress, &r.Params, &r.Total, &r.Pass,
		&r.Cursor, &r.Created, &r.Started, &r.Finished, &r.Stats, &r.Error)
	return r, err
}

func (s *Store) CreateRun(asn int, trigger string, params any, total int64) (int64, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return 0, err
	}
	r, err := s.DB.Exec(`INSERT INTO runs(asn,status,trigger,params,total,created) VALUES(?,?,?,?,?,?)`,
		asn, "queued", trigger, string(b), total, now())
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) GetRun(id int64) (Run, error) {
	r, err := scanRun(s.DB.QueryRow(`SELECT `+runCols+` FROM runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("scan #%d does not exist", id)
	}
	return r, err
}

func (s *Store) queryRuns(q string, args ...any) ([]Run, error) {
	rows, err := s.DB.Query(`SELECT `+runCols+` FROM runs `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Runs(asn, limit int) ([]Run, error) {
	if asn > 0 {
		return s.queryRuns(`WHERE asn=? ORDER BY id DESC LIMIT ?`, asn, limit)
	}
	return s.queryRuns(`ORDER BY id DESC LIMIT ?`, limit)
}

func (s *Store) RunsByStatus(status string) ([]Run, error) {
	return s.queryRuns(`WHERE status=? ORDER BY id`, status)
}

// ActiveRun returns the queued or running scan of an AS, if any.
func (s *Store) ActiveRun(asn int) (Run, bool) {
	rs, err := s.queryRuns(`WHERE asn=? AND status IN ('queued','running') ORDER BY id LIMIT 1`, asn)
	if err != nil || len(rs) == 0 {
		return Run{}, false
	}
	return rs[0], true
}

// LastDone returns the latest finished scan of an AS, by finish time; with
// beforeID > 0, the latest one that finished before scan beforeID did.
func (s *Store) LastDone(asn int, beforeID int64) (Run, bool) {
	q := `WHERE asn=? AND status='done' ORDER BY finished DESC, id DESC LIMIT 1`
	args := []any{asn}
	if beforeID > 0 {
		q = `WHERE asn=? AND status='done' AND id<>? AND finished <= (SELECT finished FROM runs WHERE id=?) ORDER BY finished DESC, id DESC LIMIT 1`
		args = append(args, beforeID)
		args = append(args, beforeID)
	}
	rs, err := s.queryRuns(q, args...)
	if err != nil || len(rs) == 0 {
		return Run{}, false
	}
	return rs[0], true
}

// LatestDone returns the most recently finished scan of an AS other than
// exclude: the baseline a running scan is compared with, even when an older
// scan is resumed after a newer one finished.
func (s *Store) LatestDone(asn int, exclude int64) (Run, bool) {
	rs, err := s.queryRuns(`WHERE asn=? AND status='done' AND id<>? ORDER BY finished DESC, id DESC LIMIT 1`, asn, exclude)
	if err != nil || len(rs) == 0 {
		return Run{}, false
	}
	return rs[0], true
}

func (s *Store) SetRunStatus(id int64, status, errMsg string) error {
	q := `UPDATE runs SET status=?, error=? WHERE id=?`
	if status == "done" || status == "failed" || status == "stopped" {
		q = `UPDATE runs SET status=?, error=?, finished=` + fmt.Sprint(now()) + ` WHERE id=?`
	}
	_, err := s.DB.Exec(q, status, errMsg, id)
	return err
}

func (s *Store) StartRun(id int64, egress string) error {
	_, err := s.DB.Exec(`UPDATE runs SET status='running', egress=?, error='',
		started=CASE WHEN started=0 THEN ? ELSE started END WHERE id=?`, egress, now(), id)
	return err
}

func (s *Store) Checkpoint(tx *sql.Tx, id int64, pass int, cursor int64) error {
	_, err := tx.Exec(`UPDATE runs SET pass=?, cursor=? WHERE id=?`, pass, cursor, id)
	return err
}

func (s *Store) SetRunParams(id int64, params any) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`UPDATE runs SET params=? WHERE id=?`, string(b), id)
	return err
}

// RollbackRun discards observations recorded at or after sinceUnix and moves
// the resume point back. Returns how many observations were dropped.
func (s *Store) RollbackRun(id, sinceUnix int64, pass int, cursor int64) (int64, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	r, err := tx.Exec(`DELETE FROM obs WHERE run_id=? AND ts>=?`, id, sinceUnix)
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	if _, err := tx.Exec(`UPDATE runs SET pass=?, cursor=? WHERE id=?`, pass, cursor, id); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func (s *Store) SetRunStats(id int64, stats any) error {
	b, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`UPDATE runs SET stats=? WHERE id=?`, string(b), id)
	return err
}

// ---------- observations ----------

type Obs struct {
	IP, Probe, State string
	TTL, Win         int
	RTTus            int64
	Opts, Src        string
	TS               int64
}

func (s *Store) InsertObs(tx *sql.Tx, runID int64, batch []Obs) error {
	st, err := tx.Prepare(`INSERT OR IGNORE INTO obs(run_id,ip,probe,state,ttl,win,rtt_us,opts,src,ts) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, o := range batch {
		if _, err := st.Exec(runID, o.IP, o.Probe, o.State, o.TTL, o.Win, o.RTTus, o.Opts, o.Src, o.TS); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) LoadObs(runID int64) ([]Obs, error) {
	rows, err := s.DB.Query(`SELECT ip,probe,state,ttl,win,rtt_us,opts,src,ts FROM obs WHERE run_id=?`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Obs
	for rows.Next() {
		var o Obs
		if err := rows.Scan(&o.IP, &o.Probe, &o.State, &o.TTL, &o.Win, &o.RTTus, &o.Opts, &o.Src, &o.TS); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---------- results ----------

type Result struct{ IP, Verdict, Reason string }

func (s *Store) SaveResults(runID int64, res []Result) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM results WHERE run_id=?`, runID); err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO results(run_id,ip,verdict,reason) VALUES(?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, r := range res {
		if _, err := st.Exec(runID, r.IP, r.Verdict, r.Reason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Results(runID int64, verdict string) ([]Result, error) {
	rows, err := s.DB.Query(`SELECT ip,verdict,reason FROM results WHERE run_id=? AND (?='' OR verdict=?)`, runID, verdict, verdict)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Result
	for rows.Next() {
		var r Result
		if err := rows.Scan(&r.IP, &r.Verdict, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FirstSeen returns, per IP, the start of the first scan where it was alive.
func (s *Store) FirstSeen(asn int) (map[string]int64, error) {
	rows, err := s.DB.Query(`SELECT r.ip, MIN(u.started) FROM results r JOIN runs u ON u.id=r.run_id
		WHERE u.asn=? AND r.verdict='alive' GROUP BY r.ip`, asn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var ip string
		var t int64
		if err := rows.Scan(&ip, &t); err != nil {
			return nil, err
		}
		out[ip] = t
	}
	return out, rows.Err()
}

// ---------- schedules ----------

type Schedule struct {
	ID         int64
	ASN        int
	Spec       string
	Enabled    bool
	Last, Next int64
}

func (s *Store) AddSchedule(asn int, spec string, next int64) (int64, error) {
	r, err := s.DB.Exec(`INSERT INTO schedules(asn,spec,enabled,next) VALUES(?,?,1,?)`, asn, spec, next)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) Schedules(asn int) ([]Schedule, error) {
	rows, err := s.DB.Query(`SELECT id,asn,spec,enabled,last,next FROM schedules WHERE (?=0 OR asn=?) ORDER BY id`, asn, asn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		var sc Schedule
		var en int
		if err := rows.Scan(&sc.ID, &sc.ASN, &sc.Spec, &en, &sc.Last, &sc.Next); err != nil {
			return nil, err
		}
		sc.Enabled = en == 1
		out = append(out, sc)
	}
	return out, rows.Err()
}

func (s *Store) UpdateSchedule(id int64, enabled bool, last, next int64) error {
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.DB.Exec(`UPDATE schedules SET enabled=?, last=?, next=? WHERE id=?`, en, last, next, id)
	return err
}

func (s *Store) DelSchedule(id int64) (bool, error) {
	r, err := s.DB.Exec(`DELETE FROM schedules WHERE id=?`, id)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}
