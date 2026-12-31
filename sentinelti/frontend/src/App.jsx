import { useEffect, useRef, useState } from "react";
import { scoreUrl } from "./api/scanApi";
import { fetchAIExplanation } from "./api/aiApi";
import UrlForm from "./components/UrlForm";
import VerdictCard from "./components/VerdictCard";
import ModelInsightPanel from "./components/ModelInsightPanel";
import ErrorBoundary from "./components/ErrorBoundary";
import useModelInfo from "./hooks/useModelInfo";

function scanFailureMessage(status) {
  switch (status) {
    case 504:
      return "The scan timed out. Retry the scan in a moment.";
    case 429:
      return "Too many scans. Wait a moment before trying again.";
    case 413:
      return "This address is too long to scan.";
    case 422:
      return "Scan failed. Check the address and try again.";
    default:
      return "Scan failed. The service may be unavailable. Try again shortly.";
  }
}

function getAIFallbackTone(error) {
  const normalized = String(error?.message || "").toLowerCase();

  if (error?.errorType === "score_changed") {
    return {
      title: "Scan results changed",
      needsRescan: true,
      detail: "Run a new scan before requesting another AI summary.",
    };
  }

  if (normalized.includes("currently unavailable")) {
    return {
      title: "AI summary unavailable",
      detail:
        "AI-assisted explanations are turned off or temporarily unavailable right now.",
    };
  }

  if (normalized.includes("could not be generated")) {
    return {
      title: "AI summary unavailable",
      detail:
        "The AI rewrite could not be generated for this scan, but the deterministic result is still complete.",
    };
  }

  if (normalized.includes("not authorized")) {
    return {
      title: "AI summary unavailable",
      detail:
        "The AI summary request was not authorized, but the deterministic result is still complete.",
    };
  }

  return {
    title: "AI summary unavailable",
    detail:
      "The AI rewrite is not available right now, but the deterministic result is still complete.",
  };
}

export default function App() {
  const { modelInfo, loadingModel, modelInfoError } = useModelInfo();

  const [input, setInput] = useState("");
  const [submitted, setSubmitted] = useState("");
  const edited = input.trim() !== submitted;
  const [result, setResult] = useState(null);
  const [loadingScan, setLoadingScan] = useState(false);
  const [status, setStatus] = useState("");
  const [statusKind, setStatusKind] = useState("idle");

  const [aiExplanation, setAIExplanation] = useState(null);
  const [loadingAI, setLoadingAI] = useState(false);
  const [aiError, setAIError] = useState(null);
  const [aiExpanded, setAIExpanded] = useState(false);

  // Each scan owns a unique signal, even when the URL is unchanged.
  const activeScan = useRef(null);
  useEffect(() => () => activeScan.current?.abort(), []);

  async function handleScan(url) {
    setSubmitted(url);
    activeScan.current?.abort();
    activeScan.current = new AbortController();
    const { signal } = activeScan.current;
    setLoadingAI(false);
    setLoadingScan(true);
    setStatus("Analyzing URL...");
    setStatusKind("working");
    setResult(null);
    setAIExplanation(null);
    setAIError(null);
    setAIExpanded(false);

    try {
      const data = await scoreUrl(url, { signal });
      if (signal.aborted) return;
      setResult(data);
      setStatus("Scan complete.");
      setStatusKind("success");
    } catch (error) {
      if (signal.aborted) return;
      setStatus(scanFailureMessage(error?.status));
      setStatusKind("error");
    } finally {
      if (!signal.aborted) setLoadingScan(false);
    }
  }

  async function handleGenerateAISummary() {
    if (!result?.url || loadingAI) return;
    const { signal } = activeScan.current;

    try {
      setLoadingAI(true);
      setAIError(null);
      setAIExpanded(true);

      if (!result.score_fingerprint) {
        throw new Error("AI summary currently unavailable for this scan.");
      }
      const data = await fetchAIExplanation(result.url, {
        signal,
        fingerprint: result.score_fingerprint,
      });
      if (signal.aborted) return;
      setAIExplanation(data.ai);
    } catch (error) {
      if (signal.aborted) return;
      setAIExplanation(null);
      setAIError(error || new Error("Could not generate AI summary."));
    } finally {
      if (!signal.aborted) setLoadingAI(false);
    }
  }

  const aiFallback = getAIFallbackTone(aiError);

  return (
    <main className="app-shell">
      <section className="hero">
        <div className="eyebrow">SentinelTI · URL safety checker</div>
        <h1>Check a link before you open it</h1>
      </section>

      <UrlForm
        url={input}
        onChange={setInput}
        onSubmit={handleScan}
        loading={loadingScan}
        retry={statusKind === "error" && !edited}
      />
      <div className={`status-line status-line--${statusKind}`} aria-live="polite" aria-atomic="true">
        {statusKind !== "error" && status}
        {result && edited && (
          <strong> The address changed. Scan it to update the result below.</strong>
        )}
      </div>
      <div className="status-error" role="alert">{statusKind === "error" && status}</div>

      {result && (
        <ErrorBoundary>
          <section className="result-grid">
            <VerdictCard result={result} edited={edited} />

            <section
              className="ai-summary-card card"
              aria-labelledby="ai-summary-heading"
            >
              <div className="section-header-row ai-summary-header">
                <div>
                  <h3 id="ai-summary-heading">AI summary</h3>
                  <p className="ai-summary-note">
                    Get a simpler explanation of this scan. The verdict stays the same.
                  </p>
                </div>

                <div className="ai-summary-actions">
                  <button
                    type="button"
                    className="details-toggle"
                    onClick={() => setAIExpanded((value) => !value)}
                    aria-expanded={aiExpanded}
                    aria-controls="ai-summary-panel"
                  >
                    {aiExpanded ? "Hide AI summary" : "Show AI summary"}
                  </button>

                  <button
                    type="button"
                    className="details-toggle secondary"
                    onClick={handleGenerateAISummary}
                    disabled={loadingAI || !result?.url || aiFallback.needsRescan}
                  >
                    {loadingAI
                      ? "Generating..."
                      : aiExplanation
                        ? "Regenerate summary"
                        : "Generate AI summary"}
                  </button>
                </div>
              </div>

              {aiExpanded ? (
                <div
                  id="ai-summary-panel"
                  className="ai-summary-panel"
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  {loadingAI ? (
                    <p className="status-muted">
                      Generating a plain-language AI summary...
                    </p>
                  ) : null}

                  {aiError ? (
                    <div className="ai-fallback-message">
                      <p className="status-error">{aiFallback.title}</p>
                      <p className="status-muted">{aiFallback.detail}</p>
                      {!aiFallback.needsRescan && (
                        <p className="status-muted">
                          You can still rely on the deterministic verdict,
                          explanation, and detailed reasons shown above.
                        </p>
                      )}
                    </div>
                  ) : null}

                  {!aiExplanation && !loadingAI && !aiError ? (
                    <p className="status-muted">
                      Generate a plain-language AI summary for this result when
                      you want a simpler explanation.
                    </p>
                  ) : null}

                  {aiExplanation ? (
                    <div className="ai-summary-content">
                      <p>{aiExplanation.summary}</p>
                      <p>{aiExplanation.guidance}</p>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </section>
          </section>
        </ErrorBoundary>
      )}
      <details className="model-details">
        <summary>About the model</summary>
        <ModelInsightPanel
          modelInfo={modelInfo}
          loading={loadingModel}
          errorMessage={modelInfoError}
        />
      </details>
    </main>
  );
}
