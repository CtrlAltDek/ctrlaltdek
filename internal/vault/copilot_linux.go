//go:build linux

package vault

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
)

const (
	copilotJournalVersion = 1
	copilotJournalLimit   = 1 << 20
	copilotEntryLimit     = 1024
	copilotSlotLimit      = 100000
	copilotSecretLimit    = 64 << 10
)

var errCopilotJournal = errors.New("vault: Copilot credential journal is unavailable or uncertain")

type linuxCopilotCustody struct {
	os             *OS
	root           string
	installationID string
	profileID      string
	prefix         string
	path           string
	marker         string
	lock           string
	persistJournal func(string, []byte, bool) error
}

type linuxCopilotJournal struct {
	Version      int                          `json:"version"`
	Installation string                       `json:"installation"`
	Profile      string                       `json:"profile"`
	Sequence     uint64                       `json:"sequence"`
	Entries      map[string]linuxCopilotEntry `json:"entries"`
	Slots        map[string]bool              `json:"slots"`
	MAC          string                       `json:"mac"`
}

type linuxCopilotEntry struct {
	State  string `json:"state"`
	Slot   string `json:"slot,omitempty"`
	Commit string `json:"commit,omitempty"`
}

type linuxCopilotMarker struct {
	Version int    `json:"version"`
	Ref     string `json:"ref"`
	Prior   uint64 `json:"prior"`
	MAC     string `json:"mac"`
}

type linuxCopilotSession struct {
	custody    *linuxCopilotCustody
	release    func()
	key        []byte
	journal    linuxCopilotJournal
	fault      error
	blockedRef string
}

// NewLinuxCopilotOS configures a Linux OS vault for the experimental Copilot
// lifecycle. It creates no state; call InitializeCredentialLifecycle through
// trusted operator setup before constructing a credential manager.
func NewLinuxCopilotOS(runtimeDir, installation, profile string) (*OS, error) {
	if !validReferencePart(installation) || !validReferencePart(profile) {
		return nil, ErrBadReference
	}
	root, err := filepath.Abs(runtimeDir)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(installation + "\x00" + profile))
	profileTag := hex.EncodeToString(sum[:16])
	prefix := "copilot/" + profileTag + "/"
	o := NewOS()
	o.copilot = &linuxCopilotCustody{
		os: o, root: root, installationID: installation, profileID: profile, prefix: prefix,
		path:           filepath.Join(root, "copilot-auth-"+profileTag+".json"),
		marker:         filepath.Join(root, "copilot-auth-"+profileTag+".commit"),
		lock:           filepath.Join(root, "copilot-auth-"+profileTag+".lock"),
		persistJournal: writeAtomicLocal,
	}
	return o, nil
}

func (c *linuxCopilotCustody) installation() string { return c.installationID }
func (c *linuxCopilotCustody) profile() string      { return c.profileID }

func (c *linuxCopilotCustody) initialize(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrLocked
	}
	if err := privfs.MkdirPrivate(c.root); err != nil {
		return ErrUnavailable
	}
	release, err := acquireLocalLock(c.lock)
	if err != nil {
		return err
	}
	defer release()

	if _, err := os.Lstat(c.path); err == nil {
		return ErrLocalExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrUnavailable
	}
	if _, err := os.Lstat(c.marker); err == nil {
		return errCopilotJournal
	} else if !errors.Is(err, os.ErrNotExist) {
		return errCopilotJournal
	}
	for _, account := range []string{c.initAccount(), c.keyAccount(), c.anchorAccount(1)} {
		_, err := c.getAccount(ctx, account)
		switch {
		case errors.Is(err, ErrNotFound):
		case err == nil:
			return errCopilotJournal
		default:
			return err
		}
	}
	// Once any initialization mutation can be outstanding, retries must not
	// reuse its fixed keychain accounts, even across a process restart.
	if err := writeAtomicLocal(c.marker, []byte("initializing/v1"), false); err != nil {
		return ErrCommitUncertain
	}
	if err := c.setAccount(ctx, c.initAccount(), []byte("initialized/v1")); err != nil {
		return ErrCommitUncertain
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return ErrUnavailable
	}
	defer clear(key)
	if err := c.setAccount(ctx, c.keyAccount(), key); err != nil {
		return ErrCommitUncertain
	}
	j := linuxCopilotJournal{
		Version: copilotJournalVersion, Installation: c.installationID,
		Profile: c.profileID, Sequence: 1,
		Entries: map[string]linuxCopilotEntry{}, Slots: map[string]bool{},
	}
	if err := c.setAnchor(ctx, key, j.Sequence); err != nil {
		return ErrCommitUncertain
	}
	if err := c.writeJournal(j, key, false); err != nil {
		return err
	}
	if err := c.removeCommitMarker(); err != nil {
		return ErrCommitUncertain
	}
	return nil
}

func (c *linuxCopilotCustody) begin(ctx context.Context, profile string) (CopilotScoped, func(), error) {
	if ctx == nil || ctx.Err() != nil || profile != c.profileID {
		return nil, nil, ErrUnavailable
	}
	release, err := acquireLocalLock(c.lock)
	if err != nil {
		return nil, nil, err
	}
	s := &linuxCopilotSession{custody: c, release: release}
	j, key, blockedRef, err := c.loadJournal(ctx)
	if err != nil {
		release()
		return nil, nil, err
	}
	s.journal, s.key, s.blockedRef = j, key, blockedRef
	var once sync.Once
	closeSession := func() {
		once.Do(func() {
			clear(s.key)
			s.key = nil
			s.release()
		})
	}
	return s, closeSession, nil
}

func (c *linuxCopilotCustody) keyAccount() string {
	return c.prefix + "journal-key"
}

func (c *linuxCopilotCustody) initAccount() string {
	return c.prefix + "initialized"
}

func (c *linuxCopilotCustody) anchorAccount(seq uint64) string {
	return fmt.Sprintf("%sanchor/%020d", c.prefix, seq)
}

func (c *linuxCopilotCustody) slotAccount(refKey, slot string) string {
	return c.prefix + "entry/" + refKey + "/" + slot
}

func (c *linuxCopilotCustody) commitAccount(slot string) string {
	return c.prefix + "commit/" + slot
}

func (c *linuxCopilotCustody) callGet(ctx context.Context, account string) ([]byte, error) {
	var value string
	err := c.os.call(ctx, func() error {
		var err error
		value, err = c.os.keyringBackend().Get(ServiceName, account)
		return err
	})
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, ErrBadFormat
	}
	return raw, nil
}

func (c *linuxCopilotCustody) getAccount(ctx context.Context, account string) ([]byte, error) {
	return c.callGet(ctx, account)
}

func (c *linuxCopilotCustody) setAccount(ctx context.Context, account string, raw []byte) error {
	value := base64.StdEncoding.EncodeToString(raw)
	return c.os.call(ctx, func() error {
		return c.os.keyringBackend().Set(ServiceName, account, value)
	})
}

func (c *linuxCopilotCustody) loadJournal(ctx context.Context) (linuxCopilotJournal, []byte, string, error) {
	var markerData []byte
	if _, err := os.Lstat(c.marker); err == nil {
		if err := privfs.EnsurePrivateFile(c.marker); err != nil {
			return linuxCopilotJournal{}, nil, "", errCopilotJournal
		}
		markerData, err = os.ReadFile(c.marker)
		if err != nil || len(markerData) == 0 || len(markerData) > 1024 {
			return linuxCopilotJournal{}, nil, "", errCopilotJournal
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	if err := privfs.EnsurePrivateFile(c.path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return linuxCopilotJournal{}, nil, "", errCopilotJournal
		}
	}
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		if markerData != nil {
			return linuxCopilotJournal{}, nil, "", errCopilotJournal
		}
		_, initErr := c.getAccount(ctx, c.initAccount())
		_, keyErr := c.getAccount(ctx, c.keyAccount())
		_, anchorErr := c.getAccount(ctx, c.anchorAccount(1))
		if errors.Is(initErr, ErrNotFound) && errors.Is(keyErr, ErrNotFound) && errors.Is(anchorErr, ErrNotFound) {
			return linuxCopilotJournal{}, nil, "", ErrNotFound
		}
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	if err != nil || len(b) == 0 || len(b) > copilotJournalLimit {
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	var j linuxCopilotJournal
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if dec.Decode(&j) != nil {
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF || j.Version != copilotJournalVersion ||
		j.Installation != c.installationID || j.Profile != c.profileID || j.Sequence == 0 ||
		j.Entries == nil || len(j.Entries) > copilotEntryLimit ||
		j.Slots == nil || len(j.Slots) > copilotSlotLimit {
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}

	key, err := c.getAccount(ctx, c.keyAccount())
	if err != nil || len(key) != 32 {
		clear(key)
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	if !validJournalMAC(j, key) {
		clear(key)
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	blockedRef := ""
	if markerData != nil {
		var marker linuxCopilotMarker
		dec := json.NewDecoder(strings.NewReader(string(markerData)))
		dec.DisallowUnknownFields()
		if dec.Decode(&marker) != nil || dec.Decode(&trailing) != io.EOF ||
			marker.Version != 1 || marker.Prior == 0 || marker.Prior == ^uint64(0) ||
			(j.Sequence != marker.Prior && j.Sequence != marker.Prior+1) ||
			len(marker.Ref) != sha256.Size*2 || !validCopilotMarker(marker, key) {
			clear(key)
			return linuxCopilotJournal{}, nil, "", errCopilotJournal
		}
		blockedRef = marker.Ref
	}
	anchor, err := c.getAccount(ctx, c.anchorAccount(j.Sequence))
	if err != nil || !hmac.Equal(anchor, c.anchorValue(key, j.Sequence)) {
		clear(anchor)
		if blockedRef != "" && (err == nil || errors.Is(err, ErrNotFound)) {
			return j, key, blockedRef, nil
		}
		clear(key)
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	clear(anchor)
	if j.Sequence == ^uint64(0) {
		clear(key)
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	next, err := c.getAccount(ctx, c.anchorAccount(j.Sequence+1))
	switch {
	case err == nil:
		clear(next)
		if blockedRef != "" {
			return j, key, blockedRef, nil
		}
		clear(key)
		return linuxCopilotJournal{}, nil, "", ErrCommitUncertain
	case errors.Is(err, ErrNotFound):
	default:
		clear(key)
		return linuxCopilotJournal{}, nil, "", errCopilotJournal
	}
	return j, key, blockedRef, nil
}

func copilotMarkerMAC(marker linuxCopilotMarker, key []byte) string {
	marker.MAC = ""
	b, _ := json.Marshal(marker)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("ctrlaltdek/copilot-marker/v1\x00"))
	_, _ = mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func validCopilotMarker(marker linuxCopilotMarker, key []byte) bool {
	ref, refErr := hex.DecodeString(marker.Ref)
	got, err := hex.DecodeString(marker.MAC)
	want, _ := hex.DecodeString(copilotMarkerMAC(marker, key))
	return refErr == nil && len(ref) == sha256.Size && err == nil && hmac.Equal(got, want)
}

func (c *linuxCopilotCustody) anchorValue(key []byte, sequence uint64) []byte {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "ctrlaltdek/copilot-anchor/v1\x00%s\x00%s\x00%d", c.installationID, c.profileID, sequence)
	return mac.Sum(nil)
}

func (c *linuxCopilotCustody) setAnchor(ctx context.Context, key []byte, sequence uint64) error {
	return c.setAccount(ctx, c.anchorAccount(sequence), c.anchorValue(key, sequence))
}

func (c *linuxCopilotCustody) writeJournal(j linuxCopilotJournal, key []byte, replace bool) error {
	if j.Sequence == 0 || j.Sequence > ^uint64(0)-1 || j.Entries == nil ||
		len(j.Entries) > copilotEntryLimit || j.Slots == nil || len(j.Slots) > copilotSlotLimit {
		return errCopilotJournal
	}
	j.MAC = journalMAC(j, key)
	b, err := json.Marshal(j)
	if err != nil || len(b) > copilotJournalLimit {
		return errCopilotJournal
	}
	persist := c.persistJournal
	if persist == nil {
		persist = writeAtomicLocal
	}
	if err := persist(c.path, b, replace); err != nil {
		return err
	}
	return nil
}

func (c *linuxCopilotCustody) removeCommitMarker() error {
	if err := os.Remove(c.marker); err != nil {
		return err
	}
	return syncDirectoryLocal(filepath.Dir(c.marker))
}

func journalMAC(j linuxCopilotJournal, key []byte) string {
	j.MAC = ""
	b, _ := json.Marshal(j)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("ctrlaltdek/copilot-journal/v1\x00"))
	_, _ = mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func validJournalMAC(j linuxCopilotJournal, key []byte) bool {
	got, err := hex.DecodeString(j.MAC)
	return err == nil && hmac.Equal(got, mustDecodeJournalMAC(j, key))
}

func mustDecodeJournalMAC(j linuxCopilotJournal, key []byte) []byte {
	got, _ := hex.DecodeString(journalMAC(j, key))
	return got
}

func (s *linuxCopilotSession) save(ctx context.Context, next linuxCopilotJournal, ref string, writePendingFirst bool) error {
	if s.fault != nil {
		return ErrCommitUncertain
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if s.journal.Sequence >= ^uint64(0)-1 {
		return ErrCommitUncertain
	}
	next.Version, next.Installation, next.Profile = copilotJournalVersion, s.custody.installationID, s.custody.profileID
	next.Sequence = s.journal.Sequence + 1
	marker := linuxCopilotMarker{Version: 1, Ref: ref, Prior: s.journal.Sequence}
	marker.MAC = copilotMarkerMAC(marker, s.key)
	markerData, err := json.Marshal(marker)
	if err != nil {
		return ErrUnavailable
	}
	if err := writeAtomicLocal(s.custody.marker, markerData, s.blockedRef != ""); err != nil {
		s.fault = ErrCommitUncertain
		return ErrCommitUncertain
	}
	if writePendingFirst {
		if err := s.custody.writeJournal(next, s.key, true); err != nil {
			s.fault = ErrCommitUncertain
			return err
		}
		if err := s.custody.setAnchor(ctx, s.key, next.Sequence); err != nil {
			s.fault = ErrCommitUncertain
			return ErrCommitUncertain
		}
		if err := s.custody.removeCommitMarker(); err != nil {
			s.fault = ErrCommitUncertain
			return ErrCommitUncertain
		}
		s.journal = next
		s.blockedRef = ""
		return nil
	}
	if err := s.custody.setAnchor(ctx, s.key, next.Sequence); err != nil {
		s.fault = ErrCommitUncertain
		return ErrCommitUncertain
	}
	if err := s.custody.writeJournal(next, s.key, true); err != nil {
		s.fault = ErrCommitUncertain
		return err
	}
	if err := s.custody.removeCommitMarker(); err != nil {
		s.fault = ErrCommitUncertain
		return ErrCommitUncertain
	}
	s.journal = next
	s.blockedRef = ""
	return nil
}

func (s *linuxCopilotSession) GetScoped(ctx context.Context, ref Ref) ([]byte, error) {
	if err := s.validRef(ref); err != nil {
		return nil, err
	}
	if s.fault != nil {
		return nil, ErrCommitUncertain
	}
	if s.blockedRef != "" {
		return nil, ErrCommitUncertain
	}
	entry, ok := s.journal.Entries[refKey(ref)]
	if !ok || entry.State == "revoked" {
		return nil, ErrNotFound
	}
	if entry.State != "active" || entry.Slot == "" || entry.Commit == "" {
		return nil, ErrCommitUncertain
	}
	raw, err := s.custody.getAccount(ctx, s.custody.slotAccount(refKey(ref), entry.Slot))
	if err != nil || len(raw) > copilotSecretLimit {
		clear(raw)
		return nil, ErrUnavailable
	}
	want := s.commitValue(ref, entry.Slot, raw)
	marker, err := s.custody.getAccount(ctx, s.custody.commitAccount(entry.Slot))
	if err != nil || !hmac.Equal(marker, want) || !hmac.Equal(marker, mustDecodeHex(entry.Commit)) {
		clear(raw)
		clear(marker)
		return nil, ErrCommitUncertain
	}
	clear(marker)
	return raw, nil
}

func (s *linuxCopilotSession) SetScoped(ctx context.Context, ref Ref, secret []byte) error {
	if err := s.validRef(ref); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || s.fault != nil || s.blockedRef != "" || len(secret) > copilotSecretLimit {
		return ErrUnavailable
	}
	key := refKey(ref)
	if current, ok := s.journal.Entries[key]; ok && current.State == "pending" {
		return ErrCommitUncertain
	}
	if len(s.journal.Entries) >= copilotEntryLimit {
		if _, exists := s.journal.Entries[key]; !exists {
			return ErrCapacity
		}
	}
	if len(s.journal.Slots) >= copilotSlotLimit {
		return ErrCapacity
	}
	slot, err := s.newSlot()
	if err != nil {
		return ErrUnavailable
	}
	pending := cloneCopilotJournal(s.journal)
	pending.Entries[key] = linuxCopilotEntry{State: "pending", Slot: slot}
	pending.Slots[slot] = true
	if err := s.save(ctx, pending, key, true); err != nil {
		return err
	}
	account := s.custody.slotAccount(key, slot)
	if err := s.custody.setAccount(ctx, account, secret); err != nil {
		return ErrCommitUncertain
	}
	marker := s.commitValue(ref, slot, secret)
	if err := s.custody.setAccount(ctx, s.custody.commitAccount(slot), marker); err != nil {
		return ErrCommitUncertain
	}
	active := cloneCopilotJournal(s.journal)
	active.Entries[key] = linuxCopilotEntry{
		State: "active", Slot: slot, Commit: hex.EncodeToString(marker),
	}
	return s.save(ctx, active, key, false)
}

func (s *linuxCopilotSession) DeleteScoped(ctx context.Context, ref Ref) error {
	if err := s.validRef(ref); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || s.fault != nil || s.blockedRef != "" {
		return ErrUnavailable
	}
	key := refKey(ref)
	_, ok := s.journal.Entries[key]
	if !ok {
		return ErrNotFound
	}
	return ErrUnavailable
}

// RecoverScoped only publishes an empty revoked tombstone after the caller
// explicitly confirms external grant revocation. Ambiguous Secret Service
// items are never selected or deleted; their random account names are retired.
func (s *linuxCopilotSession) RecoverScoped(ctx context.Context, ref Ref, tombstone []byte) error {
	if err := s.validRef(ref); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || s.fault != nil {
		return ErrUnavailable
	}
	var record struct {
		State   string `json:"state"`
		Access  []byte `json:"access,omitempty"`
		Refresh []byte `json:"refresh,omitempty"`
	}
	if json.Unmarshal(tombstone, &record) != nil || record.State != "revoked" ||
		len(record.Access) != 0 || len(record.Refresh) != 0 {
		return ErrBadFormat
	}
	key := refKey(ref)
	entry, ok := s.journal.Entries[key]
	if s.blockedRef != "" && s.blockedRef != key {
		return ErrUnavailable
	}
	if s.blockedRef == "" && (!ok || entry.State != "pending") {
		return ErrUnavailable
	}
	if !ok && len(s.journal.Entries) >= copilotEntryLimit {
		return ErrUnavailable
	}
	next := cloneCopilotJournal(s.journal)
	next.Entries[key] = linuxCopilotEntry{State: "revoked"}
	return s.save(ctx, next, key, false)
}

func (s *linuxCopilotSession) validRef(ref Ref) error {
	if !validRef(ref) || ref.Purpose != PurposeConnector ||
		(ref.Identity != "github-copilot" && ref.Identity != "github-copilot-oauth-app") ||
		len(ref.ID) != 64 {
		return ErrBadReference
	}
	if _, err := hex.DecodeString(ref.ID); err != nil {
		return ErrBadReference
	}
	return nil
}

func (s *linuxCopilotSession) newSlot() (string, error) {
	for tries := 0; tries < 8; tries++ {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		slot := hex.EncodeToString(raw[:])
		used := false
		used = s.journal.Slots[slot]
		if !used {
			return slot, nil
		}
	}
	return "", errCopilotJournal
}

func (s *linuxCopilotSession) commitValue(ref Ref, slot string, secret []byte) []byte {
	sum := sha256.Sum256(secret)
	mac := hmac.New(sha256.New, s.key)
	fmt.Fprintf(mac, "ctrlaltdek/copilot-entry/v1\x00%s\x00%s\x00%s\x00",
		s.custody.installationID, s.custody.profileID, refKey(ref))
	_, _ = mac.Write([]byte(slot))
	_, _ = mac.Write(sum[:])
	return mac.Sum(nil)
}

func mustDecodeHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func cloneCopilotJournal(j linuxCopilotJournal) linuxCopilotJournal {
	next := j
	next.Entries = make(map[string]linuxCopilotEntry, len(j.Entries))
	for key, entry := range j.Entries {
		next.Entries[key] = entry
	}
	next.Slots = make(map[string]bool, len(j.Slots))
	for slot, used := range j.Slots {
		next.Slots[slot] = used
	}
	return next
}

var _ Scoped = (*OS)(nil)
var _ CopilotScoped = (*linuxCopilotSession)(nil)
