import { useState } from "react";
import DetailPanel from "./DetailPanel";

const verdicts = {
  benign: { tone: "safe", title: "No strong warning signs in the URL" },
  suspicious: { tone: "warning", title: "Use caution" },
  malicious: { tone: "danger", title: "Potentially unsafe URL" },
};

function scannedHost(url) {
  try {
    const address = url.startsWith("//") ? "https:" + url
      : /^[a-z][a-z\d+.-]*:\/\//i.test(url) ? url : "https://" + url;
    return new URL(address).hostname || "Unknown host";
  } catch {
    return "Unknown host";
  }
}

export default function VerdictCard({ result, edited }) {
  const [showAdvanced, setShowAdvanced] = useState(false);
  const { tone, title } = verdicts[result.final_label];
  const explanation = result.explanation ?? {};

  return (
    <section className={`verdict-card verdict-${tone}`} aria-labelledby="scan-host">
      <div className="verdict-card__header">
        <div>
          <span className="scan-caption">{edited ? "Last scan" : "Scanned host"}</span>
          <h2 id="scan-host" dir="ltr">{scannedHost(result.url)}</h2>
        </div>
        <span className={`verdict-badge badge-${tone}`}>
          {result.final_label} · {result.risk} risk
        </span>
      </div>
      <div className="verdict-card__body">
        <div>
          <h3>{title}</h3>
          <p className="verdict-summary">
            {explanation.user_action || "Verify the destination before opening this link."}
          </p>
        </div>
        <div className="verdict-guidance__block">
          <h3>{result.final_label === "benign" ? "What we checked" : "Why this was flagged"}</h3>
          <p>{explanation.why_flagged || "No supporting evidence was returned."}</p>
        </div>
      </div>
      <div className="verdict-card__actions">
        <button
          type="button"
          className="details-toggle"
          aria-expanded={showAdvanced}
          aria-controls="technical-details-panel"
          onClick={() => setShowAdvanced((value) => !value)}
        >
          {showAdvanced ? "Hide technical details" : "Show technical details"}
        </button>
      </div>
      <div id="technical-details-panel" className="verdict-card__details" hidden={!showAdvanced}>
        {showAdvanced && <DetailPanel result={result} />}
      </div>
    </section>
  );
}
