package broker

import (
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// Common fields of every proposal.
type Common struct {
	ConnectionID string    `json:"connectionId"`
	DataRefs     []DataRef `json:"dataRefs,omitempty"`
	Rationale    string    `json:"rationale,omitempty"`
}

func (c *Common) validate() error {
	if err := schema.Ident("connectionId", c.ConnectionID); err != nil {
		return err
	}
	if len(c.DataRefs) > 16 {
		return schema.Errf("dataRefs", "at most 16 references")
	}
	for _, r := range c.DataRefs {
		if err := schema.Ident("dataRefs.sourceId", r.SourceID); err != nil {
			return err
		}
		if err := schema.Text("dataRefs.itemId", r.ItemID, 1, 128); err != nil {
			return err
		}
	}
	if c.Rationale != "" {
		if err := schema.MultilineText("rationale", c.Rationale, 1, 500); err != nil {
			return err
		}
	}
	return nil
}

// ApproveIntent proposes approving a pull request at a reviewed head.
type ApproveIntent struct {
	Common
	Repo    string `json:"repo"`
	Number  int    `json:"number"`
	HeadSHA string `json:"headSha"`
	Body    string `json:"body,omitempty"`
}

// Validate checks field bounds.
func (a *ApproveIntent) Validate() error {
	if err := a.Common.validate(); err != nil {
		return err
	}
	if err := schema.Text("repo", a.Repo, 3, 140); err != nil {
		return err
	}
	if a.Number <= 0 || a.Number > 1e9 {
		return schema.Errf("number", "invalid PR number")
	}
	if len(a.HeadSHA) != 40 {
		return schema.Errf("headSha", "must be the full 40-character reviewed head SHA")
	}
	for _, r := range a.HeadSHA {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return schema.Errf("headSha", "must be lowercase hex")
		}
	}
	if a.Body != "" {
		return schema.MultilineText("body", a.Body, 1, 2000)
	}
	return nil
}

// PublishIntent proposes posting exact text to a registered channel.
type PublishIntent struct {
	Common
	ChannelID string `json:"channelId"`
	Text      string `json:"text"`
}

// Validate checks field bounds.
func (p *PublishIntent) Validate() error {
	if err := p.Common.validate(); err != nil {
		return err
	}
	if err := schema.Ident("channelId", p.ChannelID); err != nil {
		return err
	}
	return schema.MultilineText("text", p.Text, 1, 2000)
}
