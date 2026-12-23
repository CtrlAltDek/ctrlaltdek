package broker

import (
	"crypto/sha256"
	"errors"
	"math"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

const maxTrialSubmissions = 10000

var trialSlot = slot{"trial-budget", "selected-profile"}

type trialBudget struct {
	Profile     profile.Identity
	Submissions int
}

func (b *Broker) loadTrialBudget(selected *profile.Identity) error {
	raws, err := b.persist.LoadPolicy(trialSlot.kind)
	if err != nil {
		return err
	}
	if len(raws) > 1 {
		return errors.New("broker: inconsistent trial budget")
	}
	var budget *trialBudget
	if len(raws) == 1 {
		var saved trialBudget
		if schema.UnmarshalStrict(raws[0], schema.Limits{MaxBytes: 4096, MaxDepth: 6, MaxTokens: 100}, &saved) != nil ||
			saved.Profile.Validate() != nil || saved.Profile.Mode != profile.Live ||
			saved.Profile.Operator != profile.LocalOperator || !saved.Profile.Persistent ||
			saved.Submissions < 0 || saved.Submissions > maxTrialSubmissions {
			return errors.New("broker: invalid trial budget")
		}
		store, ok := b.persist.(interface{ Profile() profile.Identity })
		if !ok || store.Profile() != saved.Profile || b.sim {
			return errors.New("broker: trial profile mismatch")
		}
		budget = &saved
		b.versions[trialSlot] = sha256.Sum256(raws[0])
	}

	history := b.audit.List(math.MaxInt)
	bound, used := false, 0
	for i := len(history) - 1; i >= 0; i-- {
		r := history[i]
		switch {
		case r.UserRequestedInference:
			if r.Kind != "model.transfer" || r.Simulated || r.Decision != ModelPolicyAuto ||
				r.TrialState != "" || r.TrialSubmission != 0 {
				return errors.New("broker: inconsistent user-requested inference evidence")
			}
		case r.Kind == "model.trial.bound":
			if bound || budget == nil || r.Simulated || r.TrialSubmission != 0 ||
				r.TrialState != digest("trial-budget", trialBudget{Profile: budget.Profile}) {
				return errors.New("broker: inconsistent trial binding")
			}
			bound = true
		case bound && r.Kind == "model.transfer":
			used++
			if r.Simulated || used > maxTrialSubmissions || r.TrialSubmission != used ||
				r.TrialState != digest("trial-budget", trialBudget{Profile: budget.Profile, Submissions: used}) {
				return errors.New("broker: inconsistent trial submission")
			}
		case r.TrialState != "" || r.TrialSubmission != 0:
			return errors.New("broker: unexpected trial evidence")
		}
	}
	if (budget != nil) != bound || budget != nil && budget.Submissions != used {
		return errors.New("broker: missing trial budget evidence")
	}
	if budget != nil {
		if selected != nil && *selected != budget.Profile || selected == nil && b.liveTransfer != nil {
			return ErrReadOnly
		}
		b.trial = budget
		return nil
	}
	if selected == nil || b.liveTransfer != nil && b.liveTransfer.UserRequested {
		return nil
	}
	initial := trialBudget{Profile: *selected}
	notify, err := b.commitLocked(audit.Record{
		Kind: "model.trial.bound", Actor: "broker", Outcome: "bound",
		TrialState: digest("trial-budget", initial),
	}, write{trialSlot, initial})
	if err != nil {
		return err
	}
	b.trial = &initial
	notifyAudit(notify)
	return nil
}

// TrialSubmissions reports the broker-recorded live trial submissions. ok is
// false when no live trial budget is bound or a failed commit has made the
// in-memory count unreliable until storage is reopened.
func (b *Broker) TrialSubmissions() (used int, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.trial == nil {
		return 0, false
	}

	return b.trial.Submissions, b.fault == nil
}

// ModelSubmissions reports confirmed broker transfers, not provider charges.
// A fault makes the count a lower bound rather than safe-retry evidence.
func (b *Broker) ModelSubmissions() (used int, reliable bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sim || b.liveTransfer == nil {
		return 0, false
	}
	for _, record := range b.audit.List(math.MaxInt) {
		if record.Kind == "model.transfer" && !record.Simulated {
			used++
		}
	}
	return used, b.fault == nil
}
