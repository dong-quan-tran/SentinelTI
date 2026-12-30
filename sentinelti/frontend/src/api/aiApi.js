import { apiRequest } from "./baseClient";

function normalizeAIExplainResponse(value) {
  const payload = value && typeof value === "object" ? value : {};
  const deterministic =
    payload.deterministic_explanation &&
    typeof payload.deterministic_explanation === "object"
      ? payload.deterministic_explanation
      : {};
  const ai = payload.ai && typeof payload.ai === "object" ? payload.ai : {};

  return {
    deterministic_explanation: {
      summary: deterministic.summary || "",
      why_flagged: deterministic.why_flagged || "",
      user_action: deterministic.user_action || "",
      technical_notes: Array.isArray(deterministic.technical_notes)
        ? deterministic.technical_notes
        : [],
      risk: deterministic.risk || "low",
      final_label: deterministic.final_label || "benign",
    },
    ai: {
      summary: ai.summary || "",
      guidance: ai.guidance || "",
    },
  };
}

function normalizeAIError(error) {
  const errorType = String(error?.errorType || "").toLowerCase().trim();
  const detail = String(error?.detail || error?.message || "").trim();

  if (errorType === "score_changed") {
    return error;
  }

  if (errorType === "ai_disabled") {
    return new Error(
      "AI summary is currently unavailable. Your deterministic verdict is still valid."
    );
  }

  if (errorType === "ai_explanation_error") {
    return new Error(
      "AI summary could not be generated right now. Your deterministic verdict is still valid."
    );
  }

  if (error?.status === 401) {
    return new Error("AI summary request was not authorized.");
  }

  return new Error(
    detail || "Could not generate AI summary. Your deterministic verdict is still valid."
  );
}

export async function fetchAIExplanation(url, { signal, fingerprint } = {}) {
  try {
    const response = await apiRequest("/ai-explain-score", {
      method: "POST",
      signal,
      body: JSON.stringify({ url, expected_fingerprint: fingerprint }),
    });

    return normalizeAIExplainResponse(response);
  } catch (error) {
    throw normalizeAIError(error);
  }
}