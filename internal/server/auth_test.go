package server

import (
	"testing"
	"time"
)

func TestPairingCodeValidFor24Hours(t *testing.T) {
	a := newAuth()
	now := time.Now()
	a.now = func() time.Time { return now }
	token := a.IssuePairingToken()
	now = now.Add(24*time.Hour - time.Second)
	if _, _, ok := a.Pair(token); !ok {
		t.Fatal("rejected unused code before 24 hours")
	}
}

func TestPairingRenewalAfterExpiry(t *testing.T) {
	a := newAuth()
	now := time.Now()
	a.now = func() time.Time { return now }
	expired := a.IssuePairingToken()
	now = now.Add(24 * time.Hour)
	if _, _, ok := a.Pair(expired); ok {
		t.Fatal("accepted expired code")
	}
	fresh := a.IssuePairingToken()
	if _, _, ok := a.Pair(fresh); !ok {
		t.Fatal("rejected fresh code after expiry")
	}
	if _, _, ok := a.Pair(fresh); ok {
		t.Fatal("accepted a used code")
	}
}

func TestPairingLockoutRequiresFreshCode(t *testing.T) {
	a := newAuth()
	old := a.IssuePairingToken()
	for range maxPairFailure {
		a.Pair("invalid")
	}
	if _, _, ok := a.Pair(old); ok {
		t.Fatal("accepted code during lockout")
	}
	fresh := a.IssuePairingToken()
	if _, _, ok := a.Pair(old); ok {
		t.Fatal("reissuing revived a locked-out code")
	}
	if _, _, ok := a.Pair(fresh); !ok {
		t.Fatal("operator could not recover pairing after lockout")
	}
}
