package broker

import (
	"context"
	"errors"
	"slices"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// FixtureIdentity is supplied by trusted application wiring, never by a request.
// There is one paired operator per fixture installation, not one per browser tab.
type FixtureIdentity struct {
	Installation, Principal, ControlClient string
	Workspaces                             []string
	Processor                              FixtureProcessor
}

// FixtureProcessor models one synthetic registration, not a live identity or a
// transfer grant. Re-registration requires a new ID even for the same account.
type FixtureProcessor struct {
	ID, Provider, Host, Client, Principal string
	Account, Workspace, Evidence          string
	TrustProfile, HandlingPolicy          string
}

// Binding is evidence, not authority. Only the broker creates proposals from
// its configured bindings. The processor digest covers the complete registration.
type Binding struct {
	Origin          string `json:"origin"`
	Principal       string `json:"principal"`
	ControlClient   string `json:"controlClient"`
	ProfileDigest   string `json:"profileDigest"`
	Registration    string `json:"registration,omitempty"`
	ProcessorDigest string `json:"processorDigest,omitempty"`
	Workspace       string `json:"workspace,omitempty"`
}

const (
	operatorOrigin = "fixture-operator"
	agentOrigin    = "fixture-agent"
	fakeAgent      = "agent:fake"
)

var errIdentity = errors.New("missing or invalid fixture authority")

func (b *Broker) bind(cfg Config) error {
	id := cfg.Identity
	if !b.sim {
		if len(cfg.Handlers) != 0 || b.org.FixtureRequest != nil ||
			id.Installation != "" || id.Principal != "" || id.ControlClient != "" || len(id.Workspaces) != 0 || id.Processor != (FixtureProcessor{}) {
			return ErrReadOnly
		}
		for _, c := range cfg.Connections {
			if c.Simulated || !b.validMode(c.Mode) || len(c.WriteOps) != 0 || c.HasCredential || c.CredentialRef != "" {
				return ErrReadOnly
			}
		}
		// Only for the audit trail when enabling or disabling registered reads.
		b.operator = Binding{Origin: "read-only", Principal: string(profile.LocalOperator)}
		if len(b.org.Processors) != 0 && cfg.LiveTransfer == nil {
			// Reject the profile only after the existing live ledger has been
			// invalidated; otherwise restoring configuration revives consent.
			b.liveConfigErr = ErrReadOnly
		}
		return nil
	}
	if b.org.Version <= 0 || schema.Text("installation", id.Installation, 1, 128) != nil {
		return errIdentity
	}
	p := id.Processor
	for _, value := range []string{id.Principal, id.ControlClient, p.ID, p.Provider, p.Host, p.Client, p.Principal,
		p.Account, p.Workspace, p.TrustProfile, p.HandlingPolicy} {
		if value == "unknown" || schema.Ident("identity", value) != nil {
			return errIdentity
		}
	}
	if p.Evidence != "simulated" || len(id.Workspaces) == 0 {
		return errIdentity
	}
	for _, ws := range id.Workspaces {
		if schema.Ident("workspace", ws) != nil || slices.Contains(b.workspaces, ws) {
			return errIdentity
		}
		b.workspaces = append(b.workspaces, ws)
	}
	b.operator = Binding{Origin: operatorOrigin, Principal: id.Principal, ControlClient: id.ControlClient,
		ProfileDigest: digest("fixture-profile", id.Installation)}
	b.agent = b.operator
	b.agent.Origin = agentOrigin
	b.agent.Registration = p.ID
	b.agent.ProcessorDigest = digest("fixture-processor", p)
	return nil
}

func (b *Broker) current(e *Effective) bool {
	if !b.sim || !e.Simulated || e.PolicyVersion != b.org.Version {
		return false
	}
	switch e.Binding.Origin {
	case operatorOrigin:
		return e.Binding == b.operator && e.Proposer == b.operator.Principal
	case agentOrigin:
		want := b.agent
		want.Workspace = e.Binding.Workspace
		ceiling, registered := b.org.Processors[fakeAgent]
		return registered && source.ClassificationRank(ceiling) <= source.ClassificationRank(source.Restricted) &&
			slices.Contains(b.workspaces, want.Workspace) && e.Binding == want && e.Proposer == fakeAgent
	}
	return false
}

// ProposalSink is the only broker capability supplied to the fixture runner.
// It cannot select its identity, decide, retry or administer policy.
type ProposalSink struct{ broker *Broker }

// ProposalReceipt is for the in-process runner, not a model transfer. Only
// the trusted operator API can retrieve the request and its approval digest.
type ProposalReceipt struct {
	ID, State, Title, Destination string
}

func receipt(a *Action, err error) (*ProposalReceipt, error) {
	if err != nil {
		return nil, err
	}
	return &ProposalReceipt{ID: a.ID, State: a.State, Title: a.Effective.Title, Destination: a.Effective.Destination}, nil
}

func (b *Broker) AgentProposals() ProposalSink { return ProposalSink{broker: b} }

func (s ProposalSink) ProposeApprove(ctx context.Context, workspace string, in *ApproveIntent) (*ProposalReceipt, error) {
	if s.broker == nil {
		return nil, errIdentity
	}
	binding := s.broker.agent
	binding.Workspace = workspace
	return receipt(s.broker.proposeApprove(ctx, binding, in))
}

func (s ProposalSink) ProposePublish(ctx context.Context, workspace string, in *PublishIntent) (*ProposalReceipt, error) {
	if s.broker == nil {
		return nil, errIdentity
	}
	binding := s.broker.agent
	binding.Workspace = workspace
	return receipt(s.broker.proposePublish(ctx, binding, in))
}
