package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type disclosure struct {
	sink            TransferSink
	workspace       string
	terms           processorTerms
	class           source.Classification
	sources         map[string]source.Descriptor
	contributors    []string
	query           string
	items, fields   map[string]bool
	selectedSources map[string]bool
	deniedViewQuery bool
	deniedSource    bool
}

// No caller-supplied labels. Every input to an aggregate, including inputs
// that do not match a search, contributes to the envelope's ceiling.
func (d *disclosure) include(c source.Classification) {
	if source.ClassificationRank(c) > source.ClassificationRank(d.class) {
		d.class = c
	}
}

func (d *disclosure) source(id string) (source.Descriptor, bool) {
	if desc, ok := d.sources[id]; ok {
		return desc, true
	}
	desc, ok := d.sink.b.items.Descriptor(id)
	inScope := contains(d.terms.Scope.Sources, id) ||
		d.terms.Scope.SelectedViewOnly && d.selectedSources[id]
	if !ok || desc.ID != id || !inScope {
		return source.Descriptor{}, false
	}
	if !d.acceptsSourceMode(desc.Simulated) {
		d.deniedSource = true
		return source.Descriptor{}, false
	}
	if d.terms.Scope.SelectedViewData && desc.Classification != source.Public {
		d.deniedSource = true
		return source.Descriptor{}, false
	}
	if !desc.Simulated {
		d.sink.b.mu.Lock()
		conn := d.sink.b.conns[desc.ConnectionID]
		providerMatches := conn != nil && conn.Provider == desc.Provider
		d.sink.b.mu.Unlock()
		if !providerMatches {
			return source.Descriptor{}, false
		}
	}
	if readable, _ := d.sink.b.ReadAllowed(desc); !readable {
		return source.Descriptor{}, false
	}
	d.include(desc.Classification)
	d.sources[id] = desc
	return desc, true
}

func (d *disclosure) acceptsSourceMode(simulated bool) bool {
	if d.terms.Live && simulated {
		return d.terms.Scope.SelectedViewSyntheticData
	}
	return simulated == !d.terms.Live
}

func (d *disclosure) observe(desc source.Descriptor, it source.Item) bool {
	p := it.Provenance
	methodOK := p.Method == "fixture" && desc.Simulated ||
		(p.Method == "http" || p.Method == "git") && !desc.Simulated
	if it.SourceID != desc.ID || it.ID == "" || p.SourceID != desc.ID || p.ConnectionID != desc.ConnectionID ||
		!d.acceptsSourceMode(desc.Simulated) || !methodOK || p.Simulated != desc.Simulated || p.Collector == "" ||
		p.Classification != desc.Classification || p.ContentDigest != it.Digest() {
		return false
	}
	d.include(p.Classification)
	d.contributors = append(d.contributors, digest("observation", []any{it.SourceID, it.ID, p.Collector, p.ContentDigest}))
	return true
}

func (d *disclosure) viewSources(v *view.View) bool {
	d.include(source.Internal)
	for _, c := range v.Columns {
		for _, id := range c.SourceIDs {
			if _, ok := d.source(id); !ok {
				return false
			}
		}
	}
	return true
}

// Inspect the actual serialized shape, including empty containers, instead of
// trusting the projection builder to enumerate the fields it disclosed.
func (d *disclosure) inspect(raw []byte) bool {
	var tree map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(raw) > maxTransferBytes || dec.Decode(&tree) != nil || len(tree) == 0 {
		return false
	}
	return d.walk(tree, "", digest("selection", []string{d.workspace, d.query}))
}

func (d *disclosure) walk(value any, path, key string) bool {
	switch v := value.(type) {
	case map[string]any:
		if id, ok := v["itemId"].(string); ok {
			key = digest("item", []any{v["sourceId"], id})
			d.items[key] = true
		} else if id, ok := v["id"].(string); ok {
			key = digest("entity", []string{key, path, id})
		}
		for name, child := range v {
			field := name
			if path != "" {
				field = path + "." + name
			}
			if !contains(d.terms.Scope.Fields, field) {
				d.deniedViewQuery = d.sink.selected != nil && strings.HasPrefix(field, "selectedView.columns.query.")
				return false
			}
			if !d.walk(child, field, key) {
				return false
			}
		}
		return true
	case []any:
		for _, child := range v {
			if !d.walk(child, path, key) {
				return false
			}
		}
		value = len(v)
	case string:
		maxCharacters := 2000
		if path == "prompt" {
			maxCharacters = MaxCopilotPromptCharacters
		}
		if schema.MultilineText("value", v, 0, maxCharacters) != nil || hooks.ContainsSecret(v) {
			return false
		}
	}
	// Repeated reads of an unchanged field do not spend the budget again.
	// Changes to the value of the same field are new disclosures.
	d.fields[digest("field", []any{key, path, value})] = true
	return true
}

type SourceInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
}

type ContextItem struct {
	SourceID string `json:"sourceId"`
	ItemID   string `json:"itemId"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	Repo     string `json:"repo,omitempty"`
	Number   int    `json:"number,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

func projectItem(it source.Item) ContextItem {
	return ContextItem{SourceID: it.SourceID, ItemID: it.ID, Kind: it.Kind, Title: hooks.Redact(it.Title),
		Status: it.Status, Severity: it.Severity, Repo: it.Repo, Number: it.Number, Ref: it.Ref}
}

type ColumnRef struct {
	ID        string   `json:"id"`
	SourceIDs []string `json:"sourceIds"`
}

// ModelRequest is the complete fixture adapter input, not a view document.
// View identity and the optimistic concurrency token stay with the runner.
type ModelRequest struct {
	Model      string `json:"model"`
	Parameters struct {
		MaxOutputBytes int `json:"maxOutputBytes"`
	} `json:"parameters"`
	Prompt      string        `json:"prompt"`
	WorkspaceID string        `json:"workspaceId"`
	Selected    bool          `json:"selected"`
	Columns     []ColumnRef   `json:"columns"`
	Sources     []SourceInfo  `json:"sources"`
	Items       []ContextItem `json:"items"`
	Count       int           `json:"count"`
}

// ReleaseRequest returns only local bookkeeping to the runner. The adapter
// receives the newly constructed projection exclusively through deliver.
func (s TransferSink) ReleaseRequest(ctx context.Context, ws, viewID, prompt string, maxOutput int, deliver func(ModelRequest)) (revision int64, withheld int, err error) {
	d := s.begin(ws, ModelRequestOp)
	if d == nil || deliver == nil || schema.MultilineText("prompt", prompt, 1, 1000) != nil ||
		hooks.ContainsSecret(prompt) || maxOutput < 1 || maxOutput > 32<<10 {
		return 0, 0, s.deny()
	}
	d.include(source.Internal) // operator input, workspace and selection
	req := ModelRequest{Model: "fake-v1", Prompt: prompt, WorkspaceID: ws, Selected: viewID != ""}
	req.Parameters.MaxOutputBytes = maxOutput
	if req.Selected {
		if s.views == nil || schema.Ident("view", viewID) != nil {
			return 0, 0, s.deny()
		}
		v, err := s.views.Get(ws, viewID)
		if err != nil {
			return 0, 0, s.deny()
		}
		revision = v.Revision
		// Omit the entire column projection for a mixed-scope view, not
		// just individual source IDs. No title, revision or hidden count.
		if d.viewSources(v) {
			for _, c := range v.Columns {
				req.Columns = append(req.Columns, ColumnRef{c.ID, slices.Clone(c.SourceIDs)})
			}
		}
	}
	descs, _, items := s.b.items.Snapshot()
	for _, desc := range descs {
		if !contains(d.terms.Scope.Sources, desc.ID) {
			withheld += len(items[desc.ID])
			continue
		}
		current, ok := d.source(desc.ID)
		if !ok || current.Classification != desc.Classification || current.ConnectionID != desc.ConnectionID {
			return 0, 0, s.deny()
		}
		req.Sources = append(req.Sources, SourceInfo{current.ID, current.Title, string(current.Kind)})
		for _, it := range items[desc.ID] {
			if len(req.Items) >= 200 || !d.observe(current, it) {
				return 0, 0, s.deny()
			}
			req.Items = append(req.Items, projectItem(it))
		}
	}
	req.Count = len(req.Items)
	// Hand off only the serialized projection covered by the release digest,
	// never the original slices or a future non-wire field.
	var decodeErr error
	if err := d.release(ctx, req, func(raw []byte) {
		var approved ModelRequest
		if decodeErr = json.Unmarshal(raw, &approved); decodeErr == nil {
			deliver(approved)
		}
	}); err != nil {
		return 0, 0, err
	}
	if decodeErr != nil {
		return 0, 0, s.deny()
	}
	return revision, withheld, nil
}

func selectedViewItems(v *view.View, itemsBySource map[string][]source.Item, now time.Time) []source.Item {
	selected := make([]source.Item, 0)
	seen := map[string]bool{}
	for _, column := range v.Columns {
		items := make([]source.Item, 0)
		for _, id := range column.SourceIDs {
			items = append(items, itemsBySource[id]...)
		}
		for _, it := range applyViewQuery(items, column.Query, now) {
			key := it.SourceID + "\x00" + it.ID
			if !seen[key] {
				seen[key] = true
				selected = append(selected, it)
			}
		}
	}
	return selected
}

func applyViewQuery(items []source.Item, query view.Query, now time.Time) []source.Item {
	kinds, statuses, severities := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, value := range query.Kinds {
		kinds[value] = true
	}
	for _, value := range query.Status {
		statuses[value] = true
	}
	for _, value := range query.Severity {
		severities[value] = true
	}
	text := strings.ToLower(query.Text)
	var since time.Time
	switch query.Since {
	case "1h":
		since = now.Add(-time.Hour)
	case "24h":
		since = now.Add(-24 * time.Hour)
	case "7d":
		since = now.Add(-7 * 24 * time.Hour)
	case "30d":
		since = now.Add(-30 * 24 * time.Hour)
	}
	filtered := make([]source.Item, 0, len(items))
	for _, it := range items {
		if len(kinds) > 0 && !kinds[it.Kind] ||
			len(statuses) > 0 && !statuses[it.Status] ||
			len(severities) > 0 && !severities[it.Severity] ||
			!since.IsZero() && it.UpdatedAt.Before(since) {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(strings.Join(
			[]string{it.Title, it.Summary, it.Author, it.Repo, it.Ref}, " ")), text) {
			continue
		}
		filtered = append(filtered, it)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if query.Sort == "severity" && source.SeverityRank(a.Severity) != source.SeverityRank(b.Severity) {
			return source.SeverityRank(a.Severity) > source.SeverityRank(b.Severity)
		}
		if !a.UpdatedAt.Equal(b.UpdatedAt) {
			return query.Sort == "oldest" && a.UpdatedAt.Before(b.UpdatedAt) ||
				query.Sort != "oldest" && a.UpdatedAt.After(b.UpdatedAt)
		}
		return a.SourceID+"/"+a.ID < b.SourceID+"/"+b.ID
	})
	limit := query.Limit
	if limit <= 0 {
		limit = 50
	}
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered
}

const copilotResponseFormat = `Return exactly one JSON object with a required "message" string and an optional "patch" object containing "summary" string and "ops" array. No other fields, Markdown, tools, actions, or tool calls. Use only identifiers supplied in this request; never invent identifiers. If the request supplies no identifiers needed for a patch, omit "patch". A patch is an untrusted proposal, not permission to mutate anything.`

const selectedResponseFormat = copilotResponseFormat + ` For this selected view, the only supported operation is {"op":"setTitle","title":"new plain-text title"}. A valid complete example is {"message":"Proposed a title","patch":{"summary":"Rename selected view","ops":[{"op":"setTitle","title":"Release watch"}]}}. Do not include workspaceId, viewId, baseRevision, or any other operation fields. Those bindings are supplied by the broker.`

const selectedSourceResponseFormat = copilotResponseFormat + ` For this selected view and explicitly selected source, the only supported operation is one {"op":"addColumn","column":...} using exactly the source ID in selectedSource.id. Do not add any other operation or source ID. A valid complete example is {"message":"Proposed a column","patch":{"summary":"Add selected public source","ops":[{"op":"addColumn","column":{"id":"new-column","title":"Public posts","renderer":"feed","sourceIds":["SOURCE_ID_FROM_REQUEST"],"query":{},"width":"normal"}}]}}. Do not include workspaceId, viewId, baseRevision, URLs, credentials, or any other operation fields. Those bindings are supplied by the broker.`

// CopilotAutoRequest is the closed projection delivered directly from trusted
// broker code to a future provider adapter. It contains no credentials, grant
// identifiers, view mutation authority, or caller-selected routing policy.
type CopilotAutoRequest struct {
	ProtocolVersion int    `json:"protocolVersion"`
	Provider        string `json:"provider"`
	ModelPolicy     string `json:"modelPolicy"`
	Parameters      struct {
		MaxOutputBytes int `json:"maxOutputBytes"`
	} `json:"parameters"`
	Prompt         string        `json:"prompt"`
	ResponseFormat string        `json:"responseFormat"`
	WorkspaceID    string        `json:"workspaceId"`
	Sources        []SourceInfo  `json:"sources"`
	Items          []ContextItem `json:"items"`
	Count          int           `json:"count"`
	SelectedView   *view.View    `json:"selectedView,omitempty"`
	SelectedSource *SourceInfo   `json:"selectedSource,omitempty"`
}

// CopilotAutoAdapter is a narrowly scoped, trusted broker handoff. No worker
// can obtain this capability through AgentProposals or TransferTo.
type CopilotAutoAdapter struct {
	transfer TransferSink
}

// CopilotAutoTransfer returns the configured adapter handoff only when the
// persisted, current operator consent is active.
func (b *Broker) CopilotAutoTransfer() (CopilotAutoAdapter, bool) {
	if b == nil || b.sim {
		return CopilotAutoAdapter{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cfg := b.liveTransfer
	if cfg == nil {
		return CopilotAutoAdapter{}, false
	}
	g := b.transfers[cfg.Scope.ID]
	if g == nil || g.Revoked || !g.Terms.Live ||
		g.Terms.Provider != CopilotProvider || g.Terms.ModelPolicy != ModelPolicyAuto ||
		!g.Terms.UnknownDownstream || !g.Terms.OpaqueNativeTraffic ||
		b.currentLiveTransferLocked(cfg.Scope.Workspaces[0]) == nil {
		return CopilotAutoAdapter{}, false
	}
	return CopilotAutoAdapter{transfer: TransferSink{b: b, id: cfg.Scope.ID}}, true
}

// CopilotAutoPublicSources lists only sources eligible for the separately
// consented metadata-only column proposal flow.
func (b *Broker) CopilotAutoPublicSources() []SourceInfo {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.sim || b.liveTransfer == nil || !b.liveTransfer.Scope.SelectedPublicSourceMetadata ||
		b.currentLiveTransferLocked(b.liveTransfer.Processor.Workspace) == nil || b.items == nil {
		b.mu.Unlock()
		return nil
	}
	items := b.items
	b.mu.Unlock()
	// The collector snapshot calls back into the broker's read policy, so it must not run under b.mu.
	descriptors, _, _ := items.Snapshot()
	b.mu.Lock()
	defer b.mu.Unlock()
	var result []SourceInfo
	for _, desc := range descriptors {
		if info, ok := b.selectedPublicSourceLocked(desc.ID); ok {
			result = append(result, info)
		}
	}
	slices.SortFunc(result, func(a, b SourceInfo) int { return strings.Compare(a.ID, b.ID) })
	return result
}

func (b *Broker) selectedPublicSourceLocked(id string) (SourceInfo, bool) {
	if b == nil {
		return SourceInfo{}, false
	}
	cfg := b.liveTransfer
	if b.sim || cfg == nil || !cfg.Scope.SelectedPublicSourceMetadata ||
		schema.Ident("source", id) != nil || b.items == nil {
		return SourceInfo{}, false
	}
	desc, ok := b.items.Descriptor(id)
	knownKind := false
	for _, kind := range []source.Kind{source.KindGit, source.KindForge, source.KindHTTP, source.KindFeed,
		source.KindSocial, source.KindStatus, source.KindAdvisory} {
		knownKind = knownKind || desc.Kind == kind
	}
	if !ok || desc.ID != id || desc.Simulated || desc.Classification != source.Public ||
		schema.Text("source title", desc.Title, 1, 200) != nil || hooks.ContainsSecret(desc.Title) || !knownKind {
		return SourceInfo{}, false
	}
	conn := b.conns[desc.ConnectionID]
	if conn == nil || conn.Simulated || conn.Mode != ModeReadOnly || len(conn.WriteOps) != 0 ||
		conn.HasCredential || conn.CredentialRef != "" || conn.Provider != desc.Provider {
		return SourceInfo{}, false
	}
	return SourceInfo{ID: desc.ID, Title: desc.Title, Kind: string(desc.Kind)}, true
}

func (b *Broker) currentLiveTransferLocked(ws string) *processorGrant {
	s := TransferSink{b: b, id: b.liveTransfer.Scope.ID}
	return s.currentLocked(ws, ModelRequestOp)
}

// Release delivers the broker-built projection to trusted adapter code only
// after its complete serialized request, scope, hooks and audit commit pass.
func (a CopilotAutoAdapter) Release(ctx context.Context, prompt string, deliver func(CopilotAutoRequest)) error {
	if deliver == nil {
		return ErrTransferDenied
	}
	var decodeErr error
	err := a.release(ctx, prompt, func(raw []byte) {
		var approved CopilotAutoRequest
		if decodeErr = json.Unmarshal(raw, &approved); decodeErr == nil {
			deliver(approved)
		}
	})
	if err != nil {
		return err
	}
	if decodeErr != nil {
		return a.transfer.deny()
	}
	return nil
}

func (a CopilotAutoAdapter) release(ctx context.Context, prompt string, deliver func([]byte)) error {
	s := a.transfer
	if s.b == nil || deliver == nil {
		return ErrTransferDenied
	}
	b := s.b
	ws := b.liveTransfer.Processor.Workspace
	d := s.begin(ws, ModelRequestOp)
	if d == nil || schema.MultilineText("prompt", prompt, 1, MaxCopilotPromptCharacters) != nil || hooks.ContainsSecret(prompt) {
		return s.deny()
	}
	d.include(source.Internal)
	d.query = digest("request-input", prompt)
	req := CopilotAutoRequest{
		ProtocolVersion: 1,
		Provider:        d.terms.Provider,
		ModelPolicy:     d.terms.ModelPolicy,
		Prompt:          prompt,
		ResponseFormat:  copilotResponseFormat,
		WorkspaceID:     ws,
	}
	req.Parameters.MaxOutputBytes = d.terms.MaxOutputBytes
	if s.selected != nil {
		if d.terms.Scope.SelectedViewOnly {
			d.selectedSources = make(map[string]bool)
			for _, column := range s.selected.Columns {
				for _, id := range column.SourceIDs {
					d.selectedSources[id] = true
				}
			}
		}
		if !d.viewSources(s.selected) {
			err := s.deny()
			if d.deniedSource {
				return errors.Join(err, ErrSelectedSourceUnauthorized)
			}
			return err
		}
		req.SelectedView = s.selected.Clone()
		if !d.terms.Scope.IncludeSelectedViewQuery {
			for i := range req.SelectedView.Columns {
				req.SelectedView.Columns[i].Query = view.Query{}
			}
		}
		req.ResponseFormat = selectedResponseFormat
		d.query = digest("selected-request-input", []any{prompt, s.selected})
		if s.selectedSourceID != "" {
			b.mu.Lock()
			selectedSource, ok := b.selectedPublicSourceLocked(s.selectedSourceID)
			b.mu.Unlock()
			if !ok || !d.terms.Scope.SelectedPublicSourceMetadata {
				err := s.deny()
				return errors.Join(err, ErrSelectedSourceUnauthorized)
			}
			req.SelectedSource = &selectedSource
			req.ResponseFormat = selectedSourceResponseFormat
			d.include(source.Public)
			d.contributors = append(d.contributors, digest("selected-source", selectedSource))
			d.query = digest("selected-source-request-input", []any{prompt, s.selected, selectedSource})
		}
	} else if s.selectedSourceID != "" {
		err := s.deny()
		return errors.Join(err, ErrSelectedSourceUnauthorized)
	}
	descs, _, items := b.items.Snapshot()
	byID := make(map[string]source.Descriptor, len(descs))
	for _, desc := range descs {
		byID[desc.ID] = desc
	}
	sourceIDs := d.terms.Scope.Sources
	if d.terms.Scope.SelectedViewOnly {
		sourceIDs = make([]string, 0, len(d.selectedSources))
		for id := range d.selectedSources {
			sourceIDs = append(sourceIDs, id)
		}
		slices.Sort(sourceIDs)
	}
	for _, id := range sourceIDs {
		desc, ok := byID[id]
		if !ok {
			return s.deny()
		}
		current, ok := d.source(desc.ID)
		if !ok || current.Classification != desc.Classification || current.ConnectionID != desc.ConnectionID {
			return s.deny()
		}
		req.Sources = append(req.Sources, SourceInfo{current.ID, current.Title, string(current.Kind)})
		if d.terms.Scope.SelectedViewOnly {
			continue
		}
		for _, it := range items[id] {
			if len(req.Items) >= 200 || len(req.Items) >= d.terms.Scope.MaxItems || !d.observe(current, it) {
				return s.deny()
			}
			req.Items = append(req.Items, projectItem(it))
		}
	}
	if d.terms.Scope.SelectedViewOnly && d.terms.Scope.SelectedViewData && s.selected != nil {
		selected := selectedViewItems(s.selected, items, b.now())
		if len(selected) > 200 || len(selected) > d.terms.Scope.MaxItems {
			return s.deny()
		}
		for _, it := range selected {
			desc, ok := d.source(it.SourceID)
			if !ok || !d.observe(desc, it) {
				return s.deny()
			}
			req.Items = append(req.Items, projectItem(it))
		}
	}
	req.Count = len(req.Items)
	return d.release(ctx, req, deliver)
}
