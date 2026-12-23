// Package store provides encrypted runtime and policy persistence.
//
// Two SQLite databases are kept outside the Git worktree:
//   - runtime.db: view revisions, observation snapshots and ordinary audit entries
//   - policy.db:  grants, actions, dispatch claims and their atomic audit entries
//
// Each partition has its own random data key, wrapped by a root key that lives
// only in the vault (OS keychain, or the simulated fixture vault in fixture
// mode). Every sensitive value is sealed with AES-256-GCM, with associated data
// binding the profile, partition, table and record identity. A disk store
// belongs to exactly one profile (see internal/profile) and refuses to open for
// another. Lookup keys are keyed hashes, so identifiers such as view or
// source IDs are not stored in
// plaintext. If the vault is unavailable the store refuses to open.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"

	_ "modernc.org/sqlite"
)

// Errors.
var (
	ErrVaultUnavailable = errors.New("store: credential store unavailable; refusing to open encrypted storage")
	ErrRootKeyMissing   = errors.New("store: encrypted data exists but its root key is missing from the credential store")
	ErrInWorktree       = errors.New("store: runtime directory must be outside any Git worktree")
	ErrNewerSchema      = errors.New("store: database was written by a newer CtrlAltDek version")
	ErrProfileMismatch  = errors.New("store: runtime directory belongs to a different profile")
)

// Mode selects persistence.
type Mode string

const (
	Memory Mode = "memory"
	Disk   Mode = "disk"
)

// Config configures Open.
type Config struct {
	Mode  Mode
	Dir   string
	Vault vault.Vault
	// Profile is the identity this store belongs to (required). Disk stores
	// record it and refuse to open for any other profile or mode; the root key
	// account and every record's associated data are bound to its profile ID.
	Profile profile.Identity
}

const (
	partViews  = "views"
	partObs    = "observations"
	partAudit  = "audit"
	partPolicy = "policy"
)

// Store is the encrypted persistence layer.
type Store struct {
	brokerAuthority sync.RWMutex
	mu              sync.Mutex
	installID       string
	runtime         *sql.DB
	policy          *sql.DB
	policyFault     error
	viewFault       error
	viewHeads       map[viewKey]viewHead
	viewSequence    int64
	viewDataVersion int64
	keys            map[string]*crypt.Key
	unlock          func()
	profile         profile.Identity
	Dir             string
	Mode            Mode
}

// installMeta is the store's own record of which profile it belongs to. Its
// installId is the profile ID. Mode is absent only in pre-profile stores,
// which ran in fixture mode.
type installMeta struct {
	InstallID     string    `json:"installId"`
	Mode          string    `json:"mode,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	FormatVersion int       `json:"formatVersion"`
}

// Open opens or initialises storage.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if cfg.Vault == nil {
		return nil, ErrVaultUnavailable
	}
	if st := cfg.Vault.Status(ctx); st.State != vault.StateAvailable {
		return nil, fmt.Errorf("%w (%s: %s)", ErrVaultUnavailable, st.Backend, st.State)
	}
	if err := cfg.Profile.Validate(); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if cfg.Profile.Persistent != (cfg.Mode == Disk) {
		return nil, fmt.Errorf("store: profile persistence does not match %s storage", cfg.Mode)
	}
	s := &Store{keys: map[string]*crypt.Key{}, Mode: cfg.Mode, unlock: func() {}, profile: cfg.Profile}
	var runtimeDSN, policyDSN string
	existing := false
	switch cfg.Mode {
	case Memory:
		s.installID = string(cfg.Profile.Profile)
		// A fresh database name per Open, so two stores never share an in-memory database.
		name := "mem-" + crypt.RandomToken(8)
		runtimeDSN = "file:" + name + "-runtime?mode=memory"
		policyDSN = "file:" + name + "-policy?mode=memory"
	case Disk:
		dir, err := filepath.Abs(cfg.Dir)
		if err != nil {
			return nil, err
		}
		if err := CheckOutsideWorktree(dir); err != nil {
			return nil, err
		}
		if err := privfs.MkdirPrivate(dir); err != nil {
			return nil, err
		}
		if err := ensureFilesPrivate(dir); err != nil {
			return nil, err
		}
		unlock, err := lockDir(dir)
		if err != nil {
			return nil, err
		}
		s.unlock = unlock
		s.Dir = dir
		if _, err := os.Lstat(filepath.Join(dir, keyRestoreMarker)); err == nil {
			unlock()
			return nil, ErrRootKeyRestoreUncertain
		} else if !errors.Is(err, os.ErrNotExist) {
			unlock()
			return nil, err
		}
		meta, isNew, err := loadOrCreateMeta(dir, cfg.Profile)
		if err != nil {
			unlock()
			return nil, err
		}
		existing = !isNew
		s.installID = meta.InstallID
		runtimeDSN = sqliteDSN(filepath.Join(dir, "runtime.db"))
		policyDSN = sqliteDSN(filepath.Join(dir, "policy.db"))
	default:
		return nil, fmt.Errorf("store: unknown mode %q", cfg.Mode)
	}

	root, err := s.rootKey(ctx, cfg.Vault, existing)
	if err != nil {
		s.unlock()
		return nil, err
	}
	if s.runtime, err = openDB(runtimeDSN, runtimeMigrations); err != nil {
		s.Close()
		return nil, err
	}
	if s.policy, err = openDB(policyDSN, policyMigrations); err != nil {
		s.Close()
		return nil, err
	}
	for _, p := range []string{partViews, partObs, partAudit} {
		if s.keys[p], err = s.partitionKey(s.runtime, root, p); err != nil {
			s.Close()
			return nil, err
		}
	}
	if s.keys[partPolicy], err = s.partitionKey(s.policy, root, partPolicy); err != nil {
		s.Close()
		return nil, err
	}
	if cfg.Mode == Disk {
		if err := ensureFilesPrivate(s.Dir); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// storeFiles are every file the store creates or SQLite may create beside it.
var storeFiles = []string{"install.json", "broker.lock", keyRestoreMarker, "runtime.db", "runtime.db-wal", "runtime.db-shm", "runtime.db-journal", "policy.db", "policy.db-wal", "policy.db-shm", "policy.db-journal"}

// ensureFilesPrivate verifies existing store files before use (see privfs).
func ensureFilesPrivate(dir string) error {
	for _, f := range storeFiles {
		if err := privfs.EnsurePrivateFile(filepath.Join(dir, f)); err != nil {
			return err
		}
	}
	return nil
}

func sqliteDSN(path string) string {
	return "file:" + filepath.ToSlash(path) + "?_pragma=journal_mode(WAL)&_pragma=secure_delete(ON)&_pragma=temp_store(MEMORY)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"
}

func (s *Store) rootKey(ctx context.Context, v vault.Vault, existing bool) (*crypt.Key, error) {
	acct := "root/" + s.installID
	b, err := v.Get(ctx, acct)
	switch {
	case err == nil:
		return crypt.KeyFromBytes(b)
	case errors.Is(err, vault.ErrNotFound):
		if existing {
			return nil, ErrRootKeyMissing
		}
		k, err := crypt.NewKey()
		if err != nil {
			return nil, err
		}
		if err := v.Set(ctx, acct, k.Bytes()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
	}
}

func (s *Store) partitionKey(db *sql.DB, root *crypt.Key, partition string) (*crypt.Key, error) {
	var wrapped []byte
	err := db.QueryRow(`SELECT wrapped FROM keys WHERE partition = ?`, partition).Scan(&wrapped)
	if err == nil {
		return unwrapPartitionKey(root, s.installID, partition, wrapped)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	k, err := crypt.NewKey()
	if err != nil {
		return nil, err
	}
	w, err := root.Wrap(k, s.installID, partition)
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`INSERT INTO keys(partition, key_id, wrapped, created_at) VALUES(?,?,?,?)`, partition, k.IDHex(), w, time.Now().UTC().Format(time.RFC3339))
	return k, err
}

func unwrapPartitionKey(root *crypt.Key, installID, partition string, wrapped []byte) (*crypt.Key, error) {
	k, err := root.Unwrap(wrapped, installID, partition)
	if err != nil {
		return nil, fmt.Errorf("store: cannot unwrap %s key (wrong root key or tampered data)", partition)
	}
	return k, nil
}

func loadOrCreateMeta(dir string, id profile.Identity) (installMeta, bool, error) {
	p := filepath.Join(dir, "install.json")
	f, err := os.OpenFile(p, os.O_RDONLY|stateOpenFlags, 0)
	if err == nil {
		defer f.Close()
		b, err := io.ReadAll(f)
		if err != nil {
			return installMeta{}, false, err
		}
		var m installMeta
		if err := json.Unmarshal(b, &m); err != nil || m.InstallID == "" {
			return m, false, errors.New("store: install.json is corrupt")
		}
		if m.FormatVersion > 1 {
			return m, false, ErrNewerSchema
		}
		mode := m.Mode
		if mode == "" {
			mode = string(profile.Fixture)
		}
		if m.InstallID != string(id.Profile) || mode != string(id.Mode) {
			return m, false, fmt.Errorf("%w: %s holds profile %s (%s), not %s (%s)", ErrProfileMismatch, dir, m.InstallID, mode, id.Profile, id.Mode)
		}
		return m, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return installMeta{}, false, err
	}
	if _, err := os.Lstat(filepath.Join(dir, "runtime.db")); err == nil {
		return installMeta{}, false, errors.New("store: runtime.db exists without install.json; refusing to reinitialise")
	}
	m := installMeta{InstallID: string(id.Profile), Mode: string(id.Mode), CreatedAt: time.Now().UTC(), FormatVersion: 1}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := privfs.WriteNew(p, b); err != nil {
		return m, false, err
	}
	return m, true, nil
}

// CheckOutsideWorktree refuses directories inside (or equal to) a Git worktree.
func CheckOutsideWorktree(dir string) error {
	d := filepath.Clean(dir)
	for {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return fmt.Errorf("%w (found %s)", ErrInWorktree, filepath.Join(d, ".git"))
		}
		parent := filepath.Dir(d)
		if parent == d {
			return nil
		}
		d = parent
	}
}

// DefaultDir returns the platform application-data directory.
func DefaultDir() (string, error) {
	return defaultDir()
}

// InstallID returns the ID bound into this store's root key account and
// record associated data: the profile ID.
func (s *Store) InstallID() string { return s.installID }

// Profile returns the identity this store belongs to.
func (s *Store) Profile() profile.Identity { return s.profile }

// BrokerAuthorityLock serializes trusted dispatch and revocation across
// brokers sharing this store, including transparent store decorators.
func (s *Store) BrokerAuthorityLock() *sync.RWMutex { return &s.brokerAuthority }

// Close releases resources.
func (s *Store) Close() error {
	var errs []error
	if s.runtime != nil && s.policy != nil {
		// Fold the WAL back into the database so no write-ahead log outlives the broker.
		errs = append(errs, s.Checkpoint())
	}
	if s.runtime != nil {
		errs = append(errs, s.runtime.Close())
	}
	if s.policy != nil {
		errs = append(errs, s.policy.Close())
	}
	s.unlock()
	s.unlock = func() {}
	return errors.Join(errs...)
}

func (s *Store) seal(part string, v any, aad ...string) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return s.keys[part].Seal(b, crypt.AAD(append([]string{s.installID, part}, aad...)...))
}

func (s *Store) open(part string, blob []byte, v any, aad ...string) error {
	b, err := s.keys[part].Open(blob, crypt.AAD(append([]string{s.installID, part}, aad...)...))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// AppendViewRevision implements view.Store.
func (s *Store) AppendViewRevision(r view.Revision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendIndexedViewRevisionLocked(r)
}

// LoadViewRevisions implements view.Store.
func (s *Store) LoadViewRevisions() ([]view.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadIndexedViewHistoryLocked()
}

// PutObservations stores an encrypted snapshot for one source.
func (s *Store) PutObservations(sourceID string, snapshot any) error {
	key := s.keys[partObs].Blind("obs", sourceID)
	blob, err := s.seal(partObs, snapshot, "observations", key, "1")
	if err != nil {
		return err
	}
	_, err = s.runtime.Exec(`INSERT INTO observations(key, blob) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET blob=excluded.blob`, key, blob)
	return err
}

// DeleteObservations removes the cached snapshot of one source.
func (s *Store) DeleteObservations(sourceID string) error {
	key := s.keys[partObs].Blind("obs", sourceID)
	_, err := s.runtime.Exec(`DELETE FROM observations WHERE key=?`, key)
	return err
}

// GetObservations loads a snapshot for one source; found=false if absent.
func (s *Store) GetObservations(sourceID string, v any) (bool, error) {
	key := s.keys[partObs].Blind("obs", sourceID)
	var blob []byte
	err := s.runtime.QueryRow(`SELECT blob FROM observations WHERE key=?`, key).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, s.open(partObs, blob, v, "observations", key, "1")
}

// AppendAudit appends an encrypted audit record and returns its sequence number.
func (s *Store) AppendAudit(rec any) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policyFault != nil {
		return 0, s.policyFault
	}
	seq, err := s.nextAudit(s.policy, rec)
	if err != nil {
		return 0, err
	}
	blob, err := s.seal(partAudit, rec, "audit", strconv.FormatInt(seq, 10), "1")
	if err != nil {
		return 0, err
	}
	err = requireOne(s.runtime.Exec(`INSERT INTO audit(seq, blob) VALUES(?,?)`, seq, blob))
	return seq, err
}

func (s *Store) loadRuntimeAudit() ([]json.RawMessage, error) {
	rows, err := s.runtime.Query(`SELECT seq, blob FROM audit ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var seq int64
		var blob []byte
		if err := rows.Scan(&seq, &blob); err != nil {
			return nil, err
		}
		var raw json.RawMessage
		if err := s.open(partAudit, blob, &raw, "audit", strconv.FormatInt(seq, 10), "1"); err != nil {
			return nil, fmt.Errorf("audit %d: %w", seq, err)
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// LoadPolicy returns all records of a kind as raw JSON.
func (s *Store) LoadPolicy(kind string) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policyFault != nil {
		return nil, s.policyFault
	}
	return s.loadPolicy(kind)
}

func (s *Store) loadPolicy(kind string) ([]json.RawMessage, error) {
	rows, err := s.policy.Query(`SELECT key, blob FROM records WHERE kind=?`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var key string
		var blob []byte
		if err := rows.Scan(&key, &blob); err != nil {
			return nil, err
		}
		var raw json.RawMessage
		if err := s.open(partPolicy, blob, &raw, "records", kind, key, "1"); err != nil {
			return nil, fmt.Errorf("policy %s record: %w", kind, err)
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// Checkpoint flushes WAL contents into the main database files.
func (s *Store) Checkpoint() error {
	for _, db := range []*sql.DB{s.runtime, s.policy} {
		if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return err
		}
	}
	return nil
}
