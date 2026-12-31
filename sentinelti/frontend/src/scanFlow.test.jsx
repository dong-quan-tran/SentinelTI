import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import handler from "../api/[...path].js";
import App from "./App";

const origin = "https://backend.example";
const url = "https://first.example/";
const fingerprint = "a".repeat(64);

// Exercise the real form, clients, normalizers and Vercel handler in memory.
// The upstream fixture can finish even after the browser cancels its request.
function mount(upstream) {
  vi.stubEnv("SENTINELTI_RENDER_API_URL", origin);
  vi.stubEnv("SENTINELTI_RENDER_API_KEY", "x".repeat(48));
  vi.stubGlobal("fetch", async (path, options) => {
    if (path === origin + "/model-info") return Response.json({ model_meta: {} });
    if (path.startsWith(origin + "/")) {
      return upstream(path.slice(origin.length), JSON.parse(options.body));
    }
    const response = {
      headers: new Headers(),
      setHeader(key, value) { this.headers.set(key, value); },
      end(body) { this.body = body; },
    };
    await handler({
      method: options.method,
      url: path,
      headers: options.headers,
      body: options.body && JSON.parse(options.body),
    }, response);
    return new Response(response.body, {
      status: response.statusCode, headers: response.headers,
    });
  });
  const user = userEvent.setup();
  render(<App />);
  return user;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

function score(address) {
  const first = address === url;
  return Response.json({
    url: address,
    score_fingerprint: first ? fingerprint : "b".repeat(64),
    prob_malicious: first ? 0.02 : 0.99,
    final_label: first ? "benign" : "malicious",
    risk: first ? "low" : "high",
    explanation: { user_action: first ? "Check the domain." : "Avoid this link." },
  });
}

async function scan(user, address) {
  const input = screen.getByRole("textbox");
  await user.clear(input);
  await user.type(input, address);
  await user.click(screen.getByRole("button", { name: "Scan URL" }));
}

it("recovers from a gateway timeout and keeps the verdict when AI is disabled", async () => {
  const upstream = vi.fn()
    .mockRejectedValueOnce(new DOMException("Timed out", "AbortError"))
    .mockResolvedValueOnce(score(url))
    .mockResolvedValueOnce(Response.json({ error_type: "ai_disabled" }, { status: 503 }));
  const user = mount(upstream);
  await scan(user, url);
  expect(screen.getByRole("alert")).toHaveTextContent(/timed out/i);
  await user.click(screen.getByRole("button", { name: "Retry scan" }));
  expect(await screen.findByText("first.example")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Generate AI summary" }));
  expect(await screen.findByText("AI summary unavailable")).toBeInTheDocument();
  expect(screen.getByText("Check the domain.")).toBeInTheDocument();
  expect(upstream.mock.calls).toEqual([
    ["/score-url", { url }],
    ["/score-url", { url }],
    ["/ai-explain-score", { url, expected_fingerprint: fingerprint }],
  ]);
});

it("keeps the current high-risk advice when an older summary arrives last", async () => {
  const old = Promise.withResolvers();
  const summary = (text) => Response.json({ ai: { summary: text, guidance: "Verify." } });
  const upstream = vi.fn((path, body) => {
    if (path === "/score-url") return score(body.url);
    return body.url === url ? old.promise : summary("Current warning");
  });
  const user = mount(upstream);
  const generate = () => user.click(screen.getByRole("button", { name: "Generate AI summary" }));
  await scan(user, url);
  await generate();
  expect(await screen.findByText(/Generating a plain-language/i)).toBeInTheDocument();
  await scan(user, "https://second.example/");
  await generate();
  expect(await screen.findByText("Current warning")).toBeInTheDocument();
  await act(async () => old.resolve(summary("Previous advice")));
  expect(screen.getByText("second.example")).toBeInTheDocument();
  expect(screen.getByText("Current warning")).toBeInTheDocument();
  expect(screen.queryByText("Previous advice")).not.toBeInTheDocument();
});

it.each([
  [413, /too long/i],
  [422, /check the address/i],
  [429, /too many scans/i],
  [502, /unavailable/i],
])("explains a %i without exposing upstream details", async (status, message) => {
  const user = mount(() => Response.json({ detail: "Internal detail" }, { status }));
  await scan(user, url);
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent(message);
  expect(alert).not.toHaveTextContent("Internal detail");
  expect(screen.queryByText("Scanned host")).not.toBeInTheDocument();
});

it("shows the host and keeps the bare address for scoring and summary requests", async () => {
  const address = "example.com:8443/path?ref=sample";
  const upstream = vi.fn()
    .mockResolvedValueOnce(score(address))
    .mockResolvedValueOnce(Response.json({ ai: { summary: "Test summary", guidance: "Verify." } }));
  const user = mount(upstream);
  expect(screen.getByText(/assume HTTPS/i)).toBeInTheDocument();
  await scan(user, address);
  expect(await screen.findByText("example.com")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Generate AI summary" }));
  expect(await screen.findByText("Test summary")).toBeInTheDocument();
  expect(upstream.mock.calls).toEqual([
    ["/score-url", { url: address }],
    ["/ai-explain-score", { url: address, expected_fingerprint: "b".repeat(64) }],
  ]);
});
