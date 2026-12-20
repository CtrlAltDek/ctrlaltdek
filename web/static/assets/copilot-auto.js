const endpoint = "/v1/agent/copilot-auto";

export async function availability(api) {
  try {
    const result = await api("GET", endpoint);
    if (result?.available === true) return { available: true };
    if (result?.available === false) {
      return { available: false, reason: typeof result.reason === "string" && result.reason.trim() ? result.reason : "Not available." };
    }
  } catch {
    // An unreachable or older broker is not evidence that the agent is available.
  }
  return { available: false, reason: "Availability could not be verified." };
}

export function readiness(state, view, busy) {
  if (busy) return { enabled: false, message: "Request in progress." };
  if (!state?.available) return { enabled: false, message: "Copilot Auto unavailable: " + (state?.reason || "Checking availability.") };
  if (!view || !view.id || !Number.isSafeInteger(view.revision) || view.revision < 1) {
    return { enabled: false, message: "Select a view before sending a request." };
  }
  return { enabled: true, message: `Selected view: ${view.title || view.id} · revision ${view.revision}. Changes require a separate one-shot decision.` };
}

export async function send(api, prompt, workspace, view) {
  const unknown = { outcome: "unconfirmed", message: "Request outcome not confirmed. Do not retry automatically; check Needs you for a proposal." };
  if (!prompt.trim() || !workspace || !readiness({ available: true }, view, false).enabled) return unknown;
  try {
    const result = await api("POST", endpoint, { prompt, workspace, viewId: view.id, revision: view.revision });
    if (!result || typeof result.message !== "string" ||
        !(result.proposal === null || (typeof result.proposal === "object" && !Array.isArray(result.proposal)))) return unknown;
    return { outcome: "received", message: result.message, hasProposal: result.proposal !== null };
  } catch {
    return unknown;
  }
}

export function resultCard(h, result, view, openInbox) {
  return h("div", { class: "agent-card" },
    h("strong", null, "Copilot Auto"),
    h("div", { class: "small muted" }, `Request for ${view.title || view.id} · revision ${view.revision}`),
    h("div", null, result.message),
    result.hasProposal
      ? h("div", { class: "row" }, "A proposal was returned. It has not been approved or applied here.",
          h("button", { type: "button", class: "btn btn-sm", onclick: openInbox }, "Review in Needs you"))
      : result.outcome === "unconfirmed"
        ? h("button", { type: "button", class: "btn btn-sm", onclick: openInbox }, "Check Needs you")
        : null,
  );
}
