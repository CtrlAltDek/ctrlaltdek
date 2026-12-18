// Package profile defines CtrlAltDek's immutable identities and the boundary
// between fixture and live state.
//
// A profile is one mode (fixture or live) of one installation. Each profile has
// its own runtime directory, storage root key, observation cache, history,
// policy records (grants, actions, connection modes) and event stream. Nothing
// is shared between profiles, and a profile's mode never changes after it is
// created. Later increments bind records, grants, sessions and hooks to an
// Identity and to the qualified Workspace, Connection and Destination
// references below, never to bare strings.
package profile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mode is a profile's immutable operating mode.
type Mode string

const (
	// Fixture is the permanent offline demonstration, development and
	// regression-testing mode: simulated sources and outcomes, no network.
	Fixture Mode = "fixture"
	// Live reads real data. It never hosts the fixture world, fixture lab
	// controls, simulated connections or the fake agent.
	Live Mode = "live"
)

// ErrInvalid reports a malformed identity or reference.
var ErrInvalid = errors.New("profile: invalid identity")

// ParseMode accepts exactly "fixture" or "live".
func ParseMode(s string) (Mode, error) {
	m := Mode(s)
	if !m.Valid() {
		return "", fmt.Errorf("%w: mode must be %q or %q, got %q", ErrInvalid, Fixture, Live, s)
	}
	return m, nil
}

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool { return m == Fixture || m == Live }

// Identifiers. Installation and profile IDs are random and opaque; operator,
// workspace and connection IDs are short lowercase names; tenant and
// destination IDs are opaque provider values compared exactly.
type (
	InstallationID string
	ProfileID      string
	OperatorID     string
	WorkspaceID    string
	ConnectionID   string
	TenantID       string
	DestinationID  string
)

// LocalOperator is the single operator of a self-hosted installation until
// operator enrolment is decided.
const LocalOperator OperatorID = "local"

var (
	randomID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{7,63}$`)
	nameID   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
)

func check(kind, v string, re *regexp.Regexp) error {
	if !re.MatchString(v) {
		return fmt.Errorf("%w: %s %q", ErrInvalid, kind, v)
	}
	return nil
}

func checkOpaque(kind, v string) error {
	if v == "" || len(v) > 256 || !utf8.ValidString(v) || strings.TrimSpace(v) != v || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: %s %q", ErrInvalid, kind, v)
	}
	return nil
}

func (v InstallationID) Validate() error { return check("installation id", string(v), randomID) }
func (v ProfileID) Validate() error      { return check("profile id", string(v), randomID) }
func (v OperatorID) Validate() error     { return check("operator id", string(v), nameID) }
func (v WorkspaceID) Validate() error    { return check("workspace id", string(v), nameID) }
func (v ConnectionID) Validate() error   { return check("connection id", string(v), nameID) }
func (v TenantID) Validate() error       { return checkOpaque("tenant id", string(v)) }
func (v DestinationID) Validate() error  { return checkOpaque("destination id", string(v)) }

// Identity is the immutable identity of one running profile. Two identities
// are the same profile only if every field is equal.
type Identity struct {
	Installation InstallationID `json:"installationId"`
	Profile      ProfileID      `json:"profileId"`
	Mode         Mode           `json:"mode"`
	Operator     OperatorID     `json:"operatorId"`
	// Persistent is false for process-memory profiles, which never outlive the process.
	Persistent bool `json:"persistent"`
}

// Validate checks every field.
func (id Identity) Validate() error {
	if !id.Mode.Valid() {
		return fmt.Errorf("%w: mode %q", ErrInvalid, id.Mode)
	}
	return errors.Join(id.Installation.Validate(), id.Profile.Validate(), id.Operator.Validate())
}

// Workspace qualifies a workspace by its profile.
func (id Identity) Workspace(w WorkspaceID) Workspace { return Workspace{Profile: id.Profile, ID: w} }

// Connection qualifies a connection by its profile.
func (id Identity) Connection(c ConnectionID) Connection {
	return Connection{Profile: id.Profile, ID: c}
}

// Workspace is a workspace within one profile. Workspaces organise views; they
// are not a security boundary inside a profile.
type Workspace struct {
	Profile ProfileID   `json:"profileId"`
	ID      WorkspaceID `json:"workspaceId"`
}

// Validate checks both parts.
func (w Workspace) Validate() error { return errors.Join(w.Profile.Validate(), w.ID.Validate()) }

// Connection is a provider connection within one profile. The same connection
// ID in another profile is a different connection.
type Connection struct {
	Profile ProfileID    `json:"profileId"`
	ID      ConnectionID `json:"connectionId"`
}

// Validate checks both parts.
func (c Connection) Validate() error { return errors.Join(c.Profile.Validate(), c.ID.Validate()) }

// Destination is a provider target (repository, channel, endpoint) reached
// through one connection, within one provider tenant (organisation, server,
// host). A grant or decision for one destination never covers another.
type Destination struct {
	Connection Connection    `json:"connection"`
	Tenant     TenantID      `json:"tenantId"`
	ID         DestinationID `json:"destinationId"`
}

// Validate checks every part.
func (d Destination) Validate() error {
	return errors.Join(d.Connection.Validate(), d.Tenant.Validate(), d.ID.Validate())
}

// Ephemeral returns a fresh process-memory identity. Its IDs are random, so it
// can never match a persistent profile or an earlier process.
func Ephemeral(mode Mode) (Identity, error) {
	if !mode.Valid() {
		return Identity{}, fmt.Errorf("%w: mode %q", ErrInvalid, mode)
	}
	return Identity{Installation: InstallationID("mem-" + token(8)), Profile: ProfileID("mem-" + token(8)), Mode: mode, Operator: LocalOperator}, nil
}

func token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
