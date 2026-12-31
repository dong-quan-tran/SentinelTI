# SentinelTI

SentinelTI checks a URL for signs of phishing and other threats. It combines a machine learning score with URL rules and infrastructure checks, then explains the verdict and suggests what to do next.

[Quick start](#quick-start) · [Frontend](#frontend) · [CLI](#cli-usage) · [API](#http-api) · [Documentation](docs/README.md) · [Improvement plan](docs/ROADMAP.md) · [Session handoff](docs/HANDOFF.md)

A **benign** verdict means the checks found little cause for concern. It cannot guarantee a page is safe. Optional AI summaries explain the result without changing it.

## Highlights

- **Hybrid threat detection:** Combines XGBoost classification with deterministic lexical, structural, homoglyph, infrastructure, and reputation-based URL signals.
- **Historical in-dataset evaluation:** XGBoost achieved **0.9991 ROC-AUC**, **0.9985 average precision**, **99.69% accuracy**, and **99.08% malicious-class recall** on a **135,053-URL held-out test set**. These figures do not establish external URL-format generalization; see [evaluation limitations](#evaluation-limitations-and-format-shortcut-experiments).
- **Training scale:** Evaluated Logistic Regression, XGBoost, and LightGBM using **450,175 labeled URLs** across training and held-out evaluation sets.
- **Scoring performance:** A 500-iteration warmed benchmark measured **0.9 ms median** and **1.0 ms p95** core-scoring latency, sustaining **1,110 URLs/second**.
- **End-to-end enrichment:** The complete deterministic path—including DNS resolution, local IP reputation checks, risk fusion, and explanation generation—measured **104.2 ms median** and **123.6 ms p95** latency.
- [Continuous integration](.github/workflows/backend-tests.yml) runs the backend suite, frontend lint, tests and production build on pushes and pull requests.

## Architecture

```text
                    ┌─────────────────────┐
                    │   React Frontend    │
                    └─────────┬───────────┘
                              │ HTTP
                    ┌─────────▼───────────┐
                    │     FastAPI API     │
                    │ Auth + Rate Limits  │
                    └─────────┬───────────┘
                              │
          ┌───────────────────▼────────────────────┐
          │      Deterministic Scoring Pipeline     │
          │                                        │
          │  XGBoost Model + URL Feature Extraction │
          │  Heuristics + Homoglyph Detection       │
          │  DNS Resolution + Local IP Reputation   │
          │  Risk Fusion + Structured Explanations  │
          └───────┬───────────────────────┬────────┘
                  │                       │
        ┌─────────▼─────────┐   ┌────────▼──────────┐
        │ Model Artifacts   │   │ URLhaus + SQLite   │
        │ Metrics/Metadata  │   │ Threat Intelligence│
        └───────────────────┘   └───────────────────┘
```

## Quick start

### Requirements

- Python 3.11 (the version verified in CI)
- Git
- Recommended: a virtual environment
- Node.js 24 and npm for the frontend
- The checked-in model artifacts in `sentinelti/models/` for scoring

### 1. Clone the repository

```bash
git clone https://github.com/dong-quan-tran/SentinelTI.git
cd SentinelTI
```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Windows Command Prompt:

```cmd
python -m venv .venv
.\.venv\Scripts\activate.bat
```

Linux or macOS:

```bash
python -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Run the CLI or API

CLI help:

```bash
python -m sentinelti.cli --help
```

Set a local demo key before starting the API. In PowerShell:

```powershell
$env:SENTINELTI_API_KEY="change-me"
```

On Linux or macOS:

```bash
export SENTINELTI_API_KEY="change-me"
```

Then, from the repository root, start the API server:

```bash
python -m uvicorn sentinelti.api.app:app --host 127.0.0.1 --port 8000 --reload
```

Local API resources:

- Base URL: `http://localhost:8000`
- Swagger UI: `http://localhost:8000/docs`

## Frontend

SentinelTI includes a React frontend for interactive URL scoring and explanation review.

From the frontend directory:

```bash
cd sentinelti/frontend
npm ci
npm run dev
```

Typical local frontend URL:

```text
http://localhost:5173
```

The frontend calls the same-origin `/api` gateway. During local development,
Vite proxies those requests to `http://127.0.0.1:8000` and reads
`SENTINELTI_API_KEY` from the Vite server process; do not put the key in a
`VITE_` variable or browser code.

For public deployment, use the server-side Vercel gateway and Render API
configuration in [the Vercel/Render deployment guide](docs/VERCEL_RENDER_DEPLOYMENT.md).
Keep production access restricted until Vercel edge rate limiting has been
configured and verified as described in that guide.

## CLI usage

SentinelTI includes a CLI for database initialization, URLhaus ingestion, and URL scoring.

### Initialize the threat-intelligence database

```bash
python -m sentinelti.cli init
```

This creates `sentinelti.db` in the current working directory. Run the command from the repository root; the database is local runtime data and is not included in new clones.

To populate it with current URLhaus indicators, run `python -m sentinelti.cli ingest urlhaus` after initialization. Ingestion downloads data and requires network access.

### Ingest the URLhaus feed

```bash
python -m sentinelti.cli ingest urlhaus
```

This downloads recent URLhaus records and upserts malicious URL indicators into SQLite.

### Score one URL

The web app, API and CLI score `example.com/path` and `//example.com/path` as `https://example.com/path`. Include `http://` to check an HTTP link. The result keeps your original input for follow-up requests.

Human-readable output:

```bash
python -m sentinelti.cli score-url "https://example.com"
```

JSON output:

```bash
python -m sentinelti.cli score-url "https://example.com" --json
python -m sentinelti.cli score-url "https://example.com" --json-pretty
```

### Score multiple URLs

Human-readable output:

```bash
python -m sentinelti.cli score-urls "https://example.com" "http://192.168.0.1/login"
```

JSON output:

```bash
python -m sentinelti.cli score-urls "https://example.com" "http://192.168.0.1/login" --json
python -m sentinelti.cli score-urls "https://example.com" "http://192.168.0.1/login" --json-pretty
```

### Score a file

Try the [sample file](examples/urls.txt) from the repository root. Text files take one URL per line. CSV files use a column named `url` by default.

```bash
python -m sentinelti.cli score-file examples/urls.txt --output-format json --json-pretty
```

The CLI and HTTP API share the same scoring pipeline to keep classifications and explanations consistent across interfaces.

## HTTP API

SentinelTI exposes a FastAPI REST API that reuses the CLI scoring pipeline.

### Authentication

Protected endpoints require an `X-API-KEY` header.

Linux or macOS:

```bash
export SENTINELTI_API_KEY="your-secret-key"
```

Windows PowerShell:

```powershell
$env:SENTINELTI_API_KEY="your-secret-key"
```

The API has no default key: set `SENTINELTI_API_KEY` before starting it. The quick start uses `change-me` only for local development; do not use it for a deployed environment.

### Core endpoints

| Method | Endpoint | Auth | Description |
|---|---|---:|---|
| `GET` | `/health` | No | Health and version status |
| `GET` | `/health/ready` | No | Readiness check; returns 503 if the model cannot load |
| `GET` | `/model-info` | Yes | Active model metadata, metrics, thresholds, and top features |
| `POST` | `/score-url` | Yes | Score one URL |
| `POST` | `/score-urls` | Yes | Score a batch of URLs |
| `POST` | `/explain-score` | Yes | Return deterministic explanation only |
| `POST` | `/ai-explain-score` | Yes | Return deterministic and optional AI-assisted explanations |
| `GET` | `/ai-models` | Yes | List configured/available AI models |

### Score one URL

The web app, API and CLI score `example.com/path` and `//example.com/path` as `https://example.com/path`. Include `http://` to check an HTTP link. The result keeps your original input for follow-up requests.

```bash
curl -X POST "http://localhost:8000/score-url" \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: your-secret-key" \
  -d "{\"url\": \"https://example.com\"}"
```

Example response:

```json
{
  "schema_version": "1.2",
  "score_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "url": "https://example.com",
  "label": 0,
  "prob_malicious": 0.02,
  "threshold": 0.75,
  "threshold_source": "metadata",
  "heuristic": {
    "score": 0.0,
    "reasons": []
  },
  "final_label": "benign",
  "risk": "low",
  "reasons": [
    "Model score 0.02 on a scale from 0 to 1.",
    "No strong warning signs in the URL itself."
  ],
  "explanation": {
    "summary": "This URL currently appears low risk, although no automated check is perfect.",
    "why_flagged": "The model and URL checks found no strong warning signs. We found an IP address, but its reputation is unknown.",
    "user_action": "Verify the domain before signing in or sharing personal information.",
    "technical_notes": [
      "Model score 0.02 on a scale from 0 to 1.",
      "No strong warning signs in the URL itself."
    ],
    "risk": "low",
    "final_label": "benign"
  }
}
```

### Score a URL batch

```bash
curl -X POST "http://localhost:8000/score-urls" \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: your-secret-key" \
  -d "{\"urls\": [\"https://example.com\", \"https://phishy.example/login\"]}"
```

The batch endpoint returns a `results` array containing the same scoring schema used by `/score-url`.

### Deterministic explanation

```bash
curl -X POST "http://localhost:8000/explain-score" \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: your-secret-key" \
  -d "{\"url\": \"https://example.com\"}"
```

Example response:

```json
{
  "summary": "This URL currently appears low risk, although no automated check is perfect.",
  "why_flagged": "The model and URL checks found no strong warning signs. We found an IP address, but its reputation is unknown.",
  "user_action": "Verify the domain before signing in or sharing personal information.",
  "technical_notes": [
    "No strong warning signs in the URL itself."
  ],
  "risk": "low",
  "final_label": "benign"
}
```

### Model metadata

```bash
curl -X GET "http://localhost:8000/model-info" \
  -H "X-API-KEY: your-secret-key"
```

The response includes:

- Active model type and artifact version
- Training timestamp and dataset source
- Feature version and feature count
- Effective decision threshold and threshold source
- Recommended threshold metadata
- ROC-AUC and average-precision metrics
- Class counts and training parameters
- Top feature-importance entries

## How scoring works

SentinelTI combines model output and deterministic enrichment in one scoring path.

1. **Feature extraction**
   - Extracts lexical and structural URL features, including length, entropy, subdomain depth, host patterns, special characters, path patterns, protocol, risky keywords, and IP-host indicators.

2. **Machine-learning prediction**
   - Uses the preferred model artifact, currently XGBoost, to rank patterns associated with malicious URLs. The legacy field `prob_malicious` is a score from 0 to 1. It is not a calibrated chance of harm.

3. **Heuristic analysis**
   - Applies deterministic rules for suspicious patterns such as direct IP hosts, login or verification keywords, deep paths, uncommon TLDs, encoded characters, look-alike domains, and known homoglyph patterns.

4. **Infrastructure enrichment**
   - Resolves hostnames, classifies resolved IPs, and checks local IP reputation data when applicable.

5. **Risk fusion**
   - Combines the model score and deterministic signals into `benign`, `suspicious`, or `malicious` labels with `low`, `medium`, or `high` risk levels.

6. **Explanation generation**
   - Produces stable, human-readable reasons, technical notes, and user-action guidance from the deterministic result.

### How infrastructure affects the verdict

The API, browser and CLI use the same final verdict. The raw model label can differ from it.

| Observation | Effect on the final verdict |
| --- | --- |
| The IP matches the local warning list, or a host that is not explicitly internal resolves to a private or loopback address | Raise benign to suspicious (medium risk), even for a trusted domain. Keep existing suspicious and malicious verdicts. |
| The input itself is internal, such as localhost | URL rules still apply. Resolving to a local address adds no extra warning by itself. |
| DNS fails or is skipped | Explain which checks were unavailable. Keep the URL-based verdict. |
| An IP is available but its reputation is unknown | Report the gap. An unlisted address may still be unsafe. |

The browser hides query values outside editing. Plain-text CLI results show the host, verdict and advice. The browser’s raw response, JSON and CSV exports can include the full URL. Keep secrets out of submissions.

## Model evaluation

SentinelTI supports Logistic Regression, XGBoost, and LightGBM classifiers.

The historical in-dataset model comparison used 450,175 labeled URLs:

- Training set: 315,122 URLs
- Held-out test set: 135,053 URLs

| Model | ROC-AUC | Average Precision | Accuracy | Malicious Precision | Malicious Recall | Malicious F1 |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.9966 | 0.9958 | 99.37% | 99.46% | 97.82% | 98.63% |
| XGBoost | **0.9991** | **0.9985** | **99.69%** | **99.61%** | 99.08% | **99.34%** |
| LightGBM | 0.9991 | 0.9985 | 99.69% | 99.50% | **99.14%** | 99.32% |

XGBoost is the current preferred deployed model. In this historical comparison it achieved the strongest overall ROC-AUC, average precision, accuracy, and malicious-class F1; LightGBM achieved marginally higher malicious recall. This comparison alone does not establish robustness to new URL sources or formats.

Evaluation artifacts are stored in:

```text
docs/model_metrics/
```

### Evaluation limitations and format-shortcut experiments

The metrics above describe the historical in-dataset comparison, not an external
generalization guarantee. Separate fixed-split candidate experiments exposed
substantial format-associated errors on a historical external phishing dataset.
The best overall candidate still flagged 24.86% of source-labeled benign URLs;
severe apex errors remained. No candidate was promoted, and these are not new
measurements of the deployed production artifact.

See [the experiment results and limitations](docs/model_metrics/FORMAT_SHORTCUT_RESULTS.md)
and [the artifact policy](docs/model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md).
External labels are historical, current safety is unverified, and local-only
artifacts limit reproduction from a fresh clone.

## Training

The training pipeline is located in `sentinelti/ml/`.

### Training prerequisites

Install dependencies:

```bash
pip install -r requirements.txt
```

Provide a labeled CSV such as:

```text
data/urldata.csv
```

Expected columns:

- `url`
- `label`, such as `benign` or `malicious`

### Train XGBoost

```bash
python -m sentinelti.ml.train --model xgb --source kaggle --csv-path data/urldata.csv
```

### Train Logistic Regression

```bash
python -m sentinelti.ml.train --model logreg --source kaggle --csv-path data/urldata.csv
```

### Train LightGBM

```bash
python -m sentinelti.ml.train --model lgbm --source kaggle --csv-path data/urldata.csv
```

### Train with URLhaus-derived malicious data

```bash
python -m sentinelti.ml.train --model xgb --source urlhaus --csv-path data/urldata.csv
```

### Train with the built-in dummy dataset

```bash
python -m sentinelti.ml.train --model logreg --source dummy
```

Training outputs model artifacts under:

```text
sentinelti/models/
```

Metrics and evaluation reports are written under:

```text
docs/model_metrics/
```

## AI-assisted explanations

SentinelTI supports optional AI-assisted rewrites of deterministic explanations.

The AI layer is intentionally separated from deterministic scoring:

- Deterministic scoring remains the decision authority.
- AI output is advisory and intended only to improve readability.
- AI output cannot modify `label`, `prob_malicious`, `threshold`, `risk`, or `final_label`.

### AI endpoint

To summarize an existing scan, send its original `url` and copy the
`score_fingerprint` from `/score-url` into the `expected_fingerprint` field
of `/ai-explain-score`. The frontend does this automatically. The server
rechecks the evidence before calling the provider. If it changed, run a
new scan and review the updated verdict. The fingerprint is a consistency
check and grants no access.

For a standalone explanation, omit the fingerprint to score the URL afresh.

```bash
curl -X POST "http://localhost:8000/ai-explain-score" \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: your-secret-key" \
  -d "{\"url\": \"https://example.com\"}"
```

Example response shape:

```json
{
  "deterministic_explanation": {
    "summary": "This URL appears suspicious.",
    "why_flagged": "Several phishing-like signals were detected.",
    "user_action": "Avoid opening the link until it is verified.",
    "technical_notes": [
      "Contains suspicious lexical patterns."
    ],
    "risk": "high",
    "final_label": "malicious"
  },
  "ai": {
    "summary": "This link shows several warning signs and should be treated as high risk.",
    "guidance": "Use the deterministic verdict as the primary decision signal. The AI summary is only a helper explanation."
  }
}
```

### AI configuration

AI-assisted explanations use environment variables:

| Variable | Description |
|---|---|
| `SENTINELTI_AI_ENABLED` | Enables or disables AI explanations with `true` or `false` |
| `SENTINELTI_AI_PROVIDER` | Provider name; currently `ollama` or `none` |
| `SENTINELTI_OLLAMA_ENDPOINT` | Ollama base URL, such as `http://localhost:11434` |
| `SENTINELTI_OLLAMA_MODEL` | Default Ollama model, such as `llama3.1:8b` |

Example PowerShell configuration:

```powershell
$env:SENTINELTI_AI_ENABLED="true"
$env:SENTINELTI_AI_PROVIDER="ollama"
$env:SENTINELTI_OLLAMA_ENDPOINT="http://localhost:11434"
$env:SENTINELTI_OLLAMA_MODEL="llama3.1:8b"
```

List available AI models:

```bash
curl -X GET "http://localhost:8000/ai-models" \
  -H "X-API-KEY: your-secret-key"
```

### AI error behavior

| Status | Error type | Meaning |
|---:|---|---|
| `409` | `score_changed` | The original scan no longer matches the current evidence |
| `503` | `ai_disabled` | AI explanations are disabled |
| `500` | `ai_explanation_error` | The AI provider failed after deterministic scoring succeeded |
| `422` | `ai_model_unavailable` | The requested AI model is unavailable |

AI failures do not affect deterministic scoring endpoints.

## Error handling

SentinelTI returns JSON error responses for common API failure modes.

| Status | Meaning |
|---:|---|
| `401` | Missing or invalid API key |
| `422` | Invalid request body or unavailable AI model |
| `429` | Rate limit exceeded |
| `500` | Internal scoring or AI-provider error |
| `503` | AI explanations disabled |

Example rate-limit response:

```json
{
  "detail": "Rate limit exceeded. Try again later."
}
```

Rate-limited responses may include:

- `X-RateLimit-Limit`
- `X-RateLimit-Remaining`
- `X-RateLimit-Reset`
- `Retry-After`

## Performance benchmark

SentinelTI includes a reproducible benchmark for deterministic scoring. The benchmark excludes optional AI generation and measures both the compute-oriented scoring path and full deterministic enrichment.

Run the benchmark from the repository root:

```bash
python -m scripts.benchmark_scoring --iterations 500 --warmup 25
```

The benchmark writes results to:

```text
docs/model_metrics/benchmark_scoring.json
```

Current warmed benchmark environment:

- Python 3.11.9
- Windows 10
- Intel64 CPU
- XGBoost model with feature version `v2`
- Malicious threshold: `0.75`

| Path | Median Latency | p95 Latency | Throughput | Includes |
|---|---:|---:|---:|---|
| Core scoring | 0.9 ms | 1.0 ms | 1,110 URLs/sec | Feature extraction, XGBoost inference, heuristic analysis |
| End-to-end deterministic enrichment | 104.2 ms | 123.6 ms | 9.31 URLs/sec | Core scoring, DNS resolution, local IP reputation, risk fusion, deterministic explanations |

End-to-end enrichment is network-sensitive because hostname resolution is included. Use core-scoring results for compute-performance comparison and enriched results for realistic investigation-path latency.

## Testing

Run the backend suite from the repository root.

```bash
python -m pytest
```

GitHub Actions runs the [offline scoring checks](tests/test_offline_regression.py) as part of pytest on every push and pull request. To run just those checks, use `python -m pytest -q tests/test_offline_regression.py`.

These tests use the shipped model, a bundled suffix list and fixed DNS and reputation responses. On the manual sample, the model and final verdict must each warn on all 60 malicious examples and at most 36 of 47 benign examples. At least 58 malicious examples must receive a high-risk verdict, with at most six high-risk false alarms. Seven ambiguous examples are excluded. Separate checks cover sign-ins, bare hosts, redirects and changes in infrastructure evidence.

These limits track regressions on known examples. They do not measure accuracy on new traffic. Review changed predictions before updating a limit.

Run frontend checks in a separate shell from the repository root.

```bash
cd sentinelti/frontend
npm ci
npm run lint
npm run test -- --run
npm run build
```

Run focused backend tests from the repository root.

```bash
python -m pytest tests/test_api.py -q
python -m pytest tests/test_api_ai.py -q
python -m pytest tests/test_ml_train.py -q
python -m pytest tests/test_ml_predict_service.py -q
python -m pytest tests/test_model_metadata_service.py -q
python -m pytest tests/test_threshold_analysis.py -q
```

The test suite covers API routes, authentication, rate limiting, CLI behavior, feature extraction, model loading, model metadata, training, predictions, threshold analysis, scoring, reputation, hostname resolution, deterministic explanations, and AI-provider behavior.

## Project structure

| Path | Contents |
| --- | --- |
| [sentinelti/](sentinelti/) | Python CLI, scoring rules, enrichment and feed ingestion |
| [sentinelti/api/](sentinelti/api/) and [services/](sentinelti/services/) | FastAPI routes and shared application logic |
| [sentinelti/frontend/](sentinelti/frontend/) | React application and API gateway |
| [sentinelti/ml/](sentinelti/ml/) and [models/](sentinelti/models/) | Training, prediction and saved models |
| [data/](data/) and [examples/](examples/) | Evaluation and training data, plus a small CLI example |
| [tests/](tests/) and [scripts/](scripts/) | Backend tests and benchmarks |
| [docs/](docs/README.md) | Guides, evaluation reports, roadmap and build history |

## Future improvements

The [accuracy and usability roadmap](docs/ROADMAP.md) tracks scan consistency, clearer verdict explanations and fewer false alarms on new domains.

Before enabling anonymous public access, configure and verify the [deployment controls](docs/VERCEL_RENDER_DEPLOYMENT.md#pre-launch-verification).

## Author

SentinelTI is developed and maintained by:

- **Dong Quan Tran (Johnny)**
- Email: [dxt9721@mavs.uta.edu](mailto:dxt9721@mavs.uta.edu)
- Email: [dongquan.tran.johnny@gmail.com](mailto:dongquan.tran.johnny@gmail.com)
- GitHub: [dong-quan-tran](https://github.com/dong-quan-tran)
