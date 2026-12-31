import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "./App";
import { scoreUrl } from "./api/scanApi";
import { fetchAIExplanation } from "./api/aiApi";
import useModelInfo from "./hooks/useModelInfo";

vi.mock("./api/scanApi", () => ({
  scoreUrl: vi.fn(),
}));

vi.mock("./api/aiApi", () => ({
  fetchAIExplanation: vi.fn(),
}));

vi.mock("./hooks/useModelInfo", () => ({
  default: vi.fn(),
}));

const mockScoreResponse = {
  score_fingerprint: "a".repeat(64),
  schema_version: "1.2",
  url: "https://example.com",
  label: 0,
  prob_malicious: 0.08,
  threshold: 0.75,
  heuristic: {
    score: 0.05,
    reasons: [],
  },
  final_label: "benign",
  risk: "low",
  reasons: ["No major indicators found"],
  explanation: {
    summary: "This URL currently appears low risk.",
    why_flagged: "Few suspicious signals were detected.",
    user_action: "Proceed carefully.",
    technical_notes: ["No major indicators found"],
    risk: "low",
    final_label: "benign",
  },
  model_meta: {
    model_type: "xgb",
    threshold: 0.75,
    threshold_source: "metadata",
    recommended_threshold: 0.8,
    recommended_threshold_source: "artifact",
    metrics: {
      roc_auc: 0.99,
      average_precision: 0.98,
    },
    class_labels: {
      benign: 0,
      malicious: 1,
    },
    class_counts: {
      train_0: 10,
      train_1: 5,
      test_0: 4,
      test_1: 2,
    },
    dataset_source: {},
    training_params: {},
    training_notes: [],
    top_features: [],
    model_summary: {
      model_type: "xgb",
      dataset_name: null,
      trained_at: null,
      top_features: [],
    },
  },
};

function setupSuccessfulModelInfo() {
  useModelInfo.mockReturnValue({
    modelInfo: {
      schema_version: "1.1",
      model_meta: mockScoreResponse.model_meta,
    },
    loadingModel: false,
    modelInfoError: "",
  });
}

async function submitUrl(user, url = "https://example.com") {
  const input = screen.getByRole("textbox");
  const submitButton = screen.getByRole("button", {
    name: /scan url|analyze url|check url|submit/i,
  });

  await user.clear(input);
  await user.type(input, url);
  await user.click(submitButton);
}

describe("App AI summary panel", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    setupSuccessfulModelInfo();
    scoreUrl.mockResolvedValue(mockScoreResponse);
  });

  it("shows the default AI summary empty state after a successful scan", async () => {
    const user = userEvent.setup();
    render(<App />);

    await submitUrl(user);

    expect(await screen.findByText("Scan complete.")).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    expect(
      screen.getByText(
        /Generate a plain-language AI summary for this result/i
      )
    ).toBeInTheDocument();
  });

    it("shows loading then renders AI summary content on success", async () => {
    const user = userEvent.setup();
    render(<App />);

    let resolveAI;
    fetchAIExplanation.mockImplementation(
        () =>
        new Promise((resolve) => {
            resolveAI = resolve;
        })
    );

    await submitUrl(user);

    await user.click(
        screen.getByRole("button", { name: /show ai summary/i })
    );

    await user.click(
        screen.getByRole("button", { name: /generate ai summary/i })
    );

    expect(
        await screen.findByText(/Generating a plain-language AI summary/i)
    ).toBeInTheDocument();

    resolveAI({
        deterministic_explanation: mockScoreResponse.explanation,
        ai: {
        summary: "This looks like a low-risk URL.",
        guidance: "The AI summary supports the deterministic verdict.",
        },
    });

    expect(
        await screen.findByText("This looks like a low-risk URL.")
    ).toBeInTheDocument();

    expect(
        screen.getByText("The AI summary supports the deterministic verdict.")
    ).toBeInTheDocument();
    });

  it("shows the disabled/unavailable fallback when AI is unavailable", async () => {
    const user = userEvent.setup();
    render(<App />);

    fetchAIExplanation.mockRejectedValue(
      new Error(
        "AI summary is currently unavailable. Your deterministic verdict is still valid."
      )
    );

    await submitUrl(user);

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    await user.click(
      screen.getByRole("button", { name: /generate ai summary/i })
    );

    expect(
      await screen.findByText("AI summary unavailable")
    ).toBeInTheDocument();

    expect(
      screen.getByText(
        /AI-assisted explanations are turned off or temporarily unavailable right now/i
      )
    ).toBeInTheDocument();

    expect(
      screen.getByText(
        /You can still rely on the deterministic verdict, explanation, and detailed reasons shown above/i
      )
    ).toBeInTheDocument();
  });

  it("shows the generation failure fallback when AI generation fails", async () => {
    const user = userEvent.setup();
    render(<App />);

    fetchAIExplanation.mockRejectedValue(
      new Error(
        "AI summary could not be generated right now. Your deterministic verdict is still valid."
      )
    );

    await submitUrl(user);

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    await user.click(
      screen.getByRole("button", { name: /generate ai summary/i })
    );

    expect(
      await screen.findByText("AI summary unavailable")
    ).toBeInTheDocument();

    expect(
      screen.getByText(
        /The AI rewrite could not be generated for this scan, but the deterministic result is still complete/i
      )
    ).toBeInTheDocument();
  });

  it.each([
    ["success", "https://second.example"],
    ["failure", "https://second.example"],
    ["success", mockScoreResponse.url],
    ["failure", mockScoreResponse.url],
  ])("ignores late AI %s after scanning %s", async (outcome, url) => {
    const user = userEvent.setup();
    const first = Promise.withResolvers();
    fetchAIExplanation.mockReturnValueOnce(first.promise);
    render(<App />);
    await submitUrl(user);
    await user.click(screen.getByRole("button", { name: /generate ai summary/i }));

    scoreUrl.mockResolvedValueOnce({
      ...mockScoreResponse, url, final_label: "malicious", risk: "high",
    });
    await submitUrl(user, url);
    await user.click(screen.getByRole("button", { name: /show ai summary/i }));
    await act(async () => {
      if (outcome === "success") first.resolve({ ai: { summary: "Old advice" } });
      else first.reject(new Error("Old failure"));
    });
    expect(screen.getByText("Potentially unsafe URL")).toBeInTheDocument();
    expect(screen.queryByText("Old advice")).not.toBeInTheDocument();
    expect(screen.queryByText("AI summary unavailable")).not.toBeInTheDocument();
    expect(fetchAIExplanation.mock.calls[0][1].signal.aborted).toBe(true);
  });

  it("keeps the next summary usable while the old request settles", async () => {
    const user = userEvent.setup();
    const first = Promise.withResolvers();
    const second = Promise.withResolvers();
    fetchAIExplanation.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    render(<App />);
    const generate = () => screen.getByRole("button", { name: /generate ai summary/i });
    await submitUrl(user);
    await user.click(generate());
    await submitUrl(user);
    expect(generate()).toBeEnabled();
    await user.click(generate());
    await act(async () => first.reject(new Error("Late failure")));
    expect(screen.getByRole("button", { name: /generating/i })).toBeDisabled();
    await act(async () => second.resolve({ ai: { summary: "Current advice" } }));
    expect(screen.getByText("Current advice")).toBeInTheDocument();
    expect(screen.queryByText("AI summary unavailable")).not.toBeInTheDocument();
  });

  it("asks for a rescan if the server reports changed evidence", async () => {
    const user = userEvent.setup();
    fetchAIExplanation.mockRejectedValueOnce({ errorType: "score_changed" });
    render(<App />);
    await submitUrl(user);
    const generate = screen.getByRole("button", { name: /generate ai summary/i });
    await user.click(generate);
    expect(fetchAIExplanation).toHaveBeenCalledWith(mockScoreResponse.url, {
      signal: expect.any(AbortSignal),
      fingerprint: mockScoreResponse.score_fingerprint,
    });
    expect(await screen.findByText("Scan results changed")).toBeInTheDocument();
    expect(screen.queryByText(/you can still rely/i)).not.toBeInTheDocument();
    expect(generate).toBeDisabled();
    await submitUrl(user);
    expect(screen.getByRole("button", { name: /generate ai summary/i })).toBeEnabled();
  });

  it("keeps the verdict but skips unbound summaries for older API responses", async () => {
    const user = userEvent.setup();
    scoreUrl.mockResolvedValueOnce({ ...mockScoreResponse, score_fingerprint: null });
    render(<App />);
    await submitUrl(user);
    await user.click(screen.getByRole("button", { name: /generate ai summary/i }));
    expect(await screen.findByText("AI summary unavailable")).toBeInTheDocument();
    expect(screen.getByText("No strong warning signs in the URL")).toBeInTheDocument();
    expect(fetchAIExplanation).not.toHaveBeenCalled();
  });

  it("clears stale AI summary state when a new scan starts", async () => {
    const user = userEvent.setup();
    render(<App />);

    fetchAIExplanation.mockResolvedValue({
      deterministic_explanation: mockScoreResponse.explanation,
      ai: {
        summary: "This looks like a low-risk URL.",
        guidance: "The deterministic verdict remains primary.",
      },
    });

    await submitUrl(user, "https://example.com");

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    await user.click(
      screen.getByRole("button", { name: /generate ai summary/i })
    );

    expect(
      await screen.findByText("This looks like a low-risk URL.")
    ).toBeInTheDocument();

    scoreUrl.mockResolvedValueOnce({
      ...mockScoreResponse,
      url: "https://second-example.com",
    });

    await submitUrl(user, "https://second-example.com");

    expect(await screen.findByText("Scan complete.")).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    expect(
      screen.getByText(
        /Generate a plain-language AI summary for this result/i
      )
    ).toBeInTheDocument();

    expect(
      screen.queryByText("This looks like a low-risk URL.")
    ).not.toBeInTheDocument();
  });

  it("renders the AI panel as a polite live region when expanded", async () => {
    const user = userEvent.setup();
    render(<App />);

    await submitUrl(user);

    await user.click(
      screen.getByRole("button", { name: /show ai summary/i })
    );

    const panel = screen.getByRole("status");
    expect(panel).toHaveAttribute("aria-live", "polite");
    expect(panel).toHaveAttribute("aria-atomic", "true");
  });
});
describe("Scan results", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    setupSuccessfulModelInfo();
  });

  it.each([
    ["benign", "low", "safe", "What we checked"],
    ["suspicious", "medium", "warning", "Why this was flagged"],
    ["malicious", "high", "danger", "Why this was flagged"],
  ])("shows the scanned host and %s guidance", async (final_label, risk, tone, heading) => {
    const url = "https://example.com/path?token=private-value";
    scoreUrl.mockResolvedValue({
      ...mockScoreResponse, url, final_label, risk,
      explanation: { user_action: "Check the sender.", why_flagged: "DNS unavailable." },
    });
    const user = userEvent.setup();
    render(<App />);
    await submitUrl(user, url);
    const card = await screen.findByRole("region", { name: "example.com" });
    expect(card).toHaveClass(`verdict-${tone}`);
    expect(card).toHaveTextContent(`${final_label} · ${risk} risk`);
    expect(card).toHaveTextContent("Check the sender.");
    expect(card).toHaveTextContent(heading);
    expect(card).toHaveTextContent("DNS unavailable.");
    expect(screen.getByRole("textbox").value).not.toContain("private-value");
    expect(screen.queryByText(/model score/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /show technical details/i }));
    expect(screen.getByText(/model score/i)).toBeVisible();
    expect(document.body.textContent).not.toContain("private-value");
    await user.type(screen.getByRole("textbox"), "x");
    expect(screen.getByText(/address changed/i)).toBeVisible();
    expect(card).toHaveTextContent("Last scan");
  });

  it("lets keyboard users scroll the raw response after expanding it", async () => {
    scoreUrl.mockResolvedValue(mockScoreResponse);
    const user = userEvent.setup();
    render(<App />);
    await submitUrl(user);
    await user.click(screen.getByRole("button", { name: /show technical details/i }));
    await user.click(screen.getByRole("button", { name: /show raw response/i }));
    await user.tab();
    expect(screen.getByRole("region", { name: "Raw scan response" })).toHaveFocus();
  });

  it("announces progress and allows keyboard retry without losing the URL", async () => {
    let rejectScan;
    scoreUrl.mockImplementationOnce(() => new Promise((_, reject) => { rejectScan = reject; }))
      .mockResolvedValueOnce(mockScoreResponse);
    const user = userEvent.setup();
    render(<App />);
    await submitUrl(user);
    expect(screen.getByText("Analyzing URL...")).toHaveAttribute("aria-live", "polite");
    await act(async () => rejectScan(new Error("offline")));
    expect(screen.getByRole("alert")).toHaveTextContent("Scan failed");
    const retry = screen.getByRole("button", { name: "Retry scan" });
    retry.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("Scan complete.")).toBeVisible();
    expect(screen.getByRole("alert")).toBeEmptyDOMElement();
    expect(scoreUrl.mock.calls[1][0]).toBe(mockScoreResponse.url);
  });
});
