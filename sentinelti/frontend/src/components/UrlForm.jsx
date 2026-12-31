import { useState } from "react";

export default function UrlForm({ url, onChange, onSubmit, loading, retry }) {
  const [editing, setEditing] = useState(false);

  function handleSubmit(event) {
    event.preventDefault();
    const trimmed = url.trim();
    if (!trimmed || loading) return;
    event.nativeEvent.submitter?.focus();
    onSubmit(trimmed);
  }

  return (
    <form className="card form-card" onSubmit={handleSubmit}>
      <label className="field-label" htmlFor="url-input">
        URL to inspect
      </label>

      <div className="form-row">
        <input
          id="url-input"
          className="url-input"
          type="text"
          placeholder="https://example.com/login"
          maxLength={4096}
          required
          value={editing ? url : url.replace(/[?#].*$/, "…")}
          onFocus={() => setEditing(true)}
          onBlur={() => setEditing(false)}
          onChange={(e) => onChange(e.target.value)}
          autoComplete="off"
          spellCheck="false"
        />
        <button className="primary-btn" type="submit" aria-disabled={loading}>
          {loading ? "Scanning..." : retry ? "Retry scan" : "Scan URL"}
        </button>
      </div>

      <p className="helper-text">
        We assume HTTPS for bare domains. Include http:// for an HTTP link.
        Leave out passwords, access tokens, and private links. A low-risk result
        does not guarantee a link is safe.
      </p>
    </form>
  );
}
