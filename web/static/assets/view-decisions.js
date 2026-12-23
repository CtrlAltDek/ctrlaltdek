// One-shot local tombstones prevent retries; they are never saved consent.
export function decisionKey(profileId, proposal) {
  return `cad:view-decision:${profileId}:${proposal.ID}:${proposal.Digest}`;
}

export function canDecide(proposal, now = Date.now()) {
  return /^[a-z][a-z0-9-]{0,47}$/.test(proposal.ID || "") &&
    /^[a-f0-9]{64}$/.test(proposal.Digest || "") &&
    now < Date.parse(proposal.ExpiresAt);
}

export function decisionBody(proposal, approve) {
  if (typeof approve !== "boolean") throw new Error("Explicit decision required");
  return { digest: proposal.Digest, approve };
}

export function wasAttempted(storage, profileId, proposal) {
  try {
    return storage.getItem(decisionKey(profileId, proposal)) !== null;
  } catch {
    return true;
  }
}

export async function sendDecision(storage, profileId, proposal, approve, api) {
  const unknown = { outcome: "unconfirmed", message: "Decision not confirmed. Do not retry or infer success from later view updates." };
  if (!canDecide(proposal) || wasAttempted(storage, profileId, proposal)) return unknown;
  try {
    const key = decisionKey(profileId, proposal);
    storage.setItem(key, "attempted");
    if (storage.getItem(key) !== "attempted") return unknown;
    const result = await api("POST", `/v1/admin/view-proposals/${encodeURIComponent(proposal.ID)}/decide`, decisionBody(proposal, approve));
    if (approve && result.outcome === "applied" && result.view?.id === proposal.Patch.viewId &&
        result.view.revision === proposal.Patch.baseRevision + 1) {
      return { outcome: "applied", message: "Applied once. Completion is durably audited." };
    }
    if (!approve && result.outcome === "rejected") return { outcome: "rejected", message: "Rejected. Nothing was applied." };
  } catch {
    // A lost response cannot distinguish a completed mutation from no dispatch.
  }
  return unknown;
}

export function consentCard(h, proposal, { disabled, status, decide }) {
  const patch = proposal.Patch;
  const facts = [
    ["Workspace", patch.workspaceId], ["Selected view", patch.viewId], ["Base revision", patch.baseRevision],
    ["Selected public source", proposal.selectedSourceId || "None"],
    ["Model request", proposal.ModelRequestID], ["Selected snapshot digest", proposal.SelectedSnapshotDigest],
    ["Policy digest", proposal.PolicyDigest], ["Processor terms digest", proposal.TermsDigest],
    ["Required hooks", (proposal.RequiredHooks || []).join(", ") || "None"], ["Expires", proposal.ExpiresAt],
    ["Exact proposal digest", proposal.Digest],
  ];
  const statusID = `view-decision-status-${proposal.ID}`;
  return h("article", { class: "consent " + (disabled ? "unknown" : "pending"), tabindex: "-1",
    "aria-label": `One-shot selected-view decision — ${patch.viewId}`, "aria-describedby": statusID, dataset: { viewProposal: proposal.ID } },
    h("h3", null, "Selected-view change · approve once"),
    h("p", { class: "small" }, "This broker-bound proposal changes only the selected view. No saved consent, tools or model execution."),
    h("dl", { class: "facts" }, facts.flatMap(([label, value]) => [h("dt", null, label), h("dd", { class: "mono" }, value)])),
    h("h4", null, "Exact proposed patch"),
    h("pre", { class: "payload" }, JSON.stringify(patch, null, 2)),
    h("p", { id: statusID, role: "status", "aria-live": "polite" }, status || (disabled ? "Unavailable, expired or already attempted. Do not retry." : "Requires a fresh one-time decision.")),
    h("div", { class: "choices" },
      h("button", { type: "button", class: "btn btn-primary", disabled, onclick: () => decide(true) }, "Approve once"),
      h("button", { type: "button", class: "btn btn-danger", disabled, onclick: () => decide(false) }, "Reject"),
    ),
  );
}
