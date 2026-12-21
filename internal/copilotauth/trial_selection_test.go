package copilotauth

import (
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestTrialSelectionPersistsAndCannotSwitchAccounts(t *testing.T) {
	dir := t.TempDir()
	id := profile.Identity{Installation: "installation-1234", Profile: "profile-1234",
		Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	keyring := vault.NewFixture()
	open := func() (*store.Store, *TrialSelection) {
		t.Helper()
		s, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: dir, Vault: keyring, Profile: id})
		if err != nil {
			t.Fatal(err)
		}
		log, err := audit.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		selection, err := NewTrialSelection(id, s, log)
		if err != nil {
			t.Fatal(err)
		}
		return s, selection
	}
	s, selection := open()
	for _, invalid := range []string{"", "0", "0123", "abc"} {
		if err := selection.Select(invalid, true); err == nil {
			t.Fatalf("invalid subject %q accepted", invalid)
		}
	}
	if err := selection.Select("123", false); err == nil {
		t.Fatal("unapproved selection accepted")
	}
	if err := selection.Select("123", true); err != nil {
		t.Fatal(err)
	}
	approvedAt := selection.ApprovalTime()
	if err := selection.Select("123", true); err != nil {
		t.Fatal(err)
	}
	if err := selection.Select("456", true); err == nil {
		t.Fatal("account change accepted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, selection = open()
	defer s.Close()
	if selection.Subject() != "123" || !selection.ApprovalTime().Equal(approvedAt) || selection.Select("456", true) == nil {
		t.Fatal("selected account was not retained")
	}
}
