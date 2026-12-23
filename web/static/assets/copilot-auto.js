const endpoint = "/v1/agent/copilot-auto";
const credentialEndpoint = "/v1/agent/copilot-credential";
export const MAX_PROMPT_CHARACTERS = 4000;

export async function credentialSetupAvailable(api) {
  try {
    return (await api("GET", credentialEndpoint))?.available === true;
  } catch {
    return false;
  }
}

export function provisionCredential(api, token, accepted) {
  return api("POST", credentialEndpoint, { token, accepted });
}

export function acknowledgeRevocation(api, confirmed) {
  return api("POST", credentialEndpoint + "/revoked", { confirmed });
}

export async function availability(api) {
  try {
    const result = await api("GET", endpoint);
    const trial = result?.experimental === true ? { experimental: true } : {};
    const publicSources = Array.isArray(result?.publicSources)
      ? result.publicSources.filter((source) => source && typeof source.id === "string" &&
        typeof source.title === "string" && typeof source.kind === "string")
        .map(({ id, title, kind }) => ({ id, title, kind }))
      : [];
    const sources = publicSources.length ? { publicSources } : {};
    if (result?.available === true) return { available: true, ...trial, ...sources };
    if (result?.available === false) {
      return { available: false, reason: typeof result.reason === "string" && result.reason.trim() ? result.reason : "Not available.", ...trial };
    }
  } catch {
    // An unreachable or older broker is not evidence that the agent is available.
  }
  return { available: false, reason: "Availability could not be verified." };
}

export function readiness(state, view, busy) {
  if (busy) return { enabled: false, message: "Request in progress." };
  if (!state?.available) return { enabled: false, message: "Copilot Auto unavailable: " + (state?.reason || "Checking availability.") };
  const prefix = (state.experimental ? "Experimental live inference. " : "") +
    "Auto selects the model. Provider traffic is opaque. ";
  if (!view) return { enabled: true, message: prefix + "No view selected. This request cannot propose view changes." };
  if (!view.id || !Number.isSafeInteger(view.revision) || view.revision < 1) {
    return { enabled: false, message: "The selected view is unavailable." };
  }
  return { enabled: true, message: `${prefix}Selected view: ${view.title || view.id} · revision ${view.revision}. Changes require a separate one-shot decision.` };
}

export async function send(api, prompt, workspace, view, sourceID = "") {
  const unknown = { outcome: "unconfirmed", message: "Request outcome not confirmed. Do not retry automatically; check Needs you for a proposal." };
  if (!prompt.trim() || !workspace || sourceID && !view || !readiness({ available: true }, view, false).enabled) return unknown;
  try {
    const request = { prompt, workspace, viewId: view?.id || "", revision: view?.revision || 0 };
    if (sourceID) request.sourceId = sourceID;
    const result = await api("POST", endpoint, request);
    if (!result || typeof result.message !== "string" ||
        !(result.proposal === null || (view && typeof result.proposal === "object" && !Array.isArray(result.proposal)))) return unknown;
    return { outcome: "received", message: result.message, hasProposal: result.proposal !== null };
  } catch (error) {
    if (error?.status === 403 && error?.data?.code === "selected_query_scope") {
      return { outcome: "denied", message: "Selected view filters are not authorized for model transfer. The request was not sent." };
    }
    if (error?.status === 403 && error?.data?.code === "selected_source_scope") {
      return { outcome: "denied", message: "Selected view or source is outside the current authorized transfer scope. The request was not sent." };
    }
    if (error?.status === 503 && error?.data?.code === "not_released") {
      return { outcome: "denied", message: "The request was refused before anything was sent; no model submission was recorded. It is safe to try again once the cause is fixed." };
    }
    return unknown;
  }
}

export function resultCard(h, result, view, openInbox) {
  return h("div", { class: "agent-card" },
    h("strong", null, "Copilot Auto"),
    h("div", { class: "small muted" }, view ? `Request for ${view.title || view.id} · revision ${view.revision}` : "Request without a selected view"),
    h("div", { class: "agent-message" }, result.message),
    result.hasProposal
      ? h("div", { class: "row" }, "A proposal was returned. It has not been approved or applied here.",
          h("button", { type: "button", class: "btn btn-sm", onclick: openInbox }, "Review in Needs you"))
      : result.outcome === "unconfirmed"
        ? h("button", { type: "button", class: "btn btn-sm", onclick: openInbox }, "Check Needs you")
        : null,
  );
}
