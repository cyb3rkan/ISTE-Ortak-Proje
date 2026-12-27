/**
 * Tekli analizde eksik provider: sonuç görünür, eksik kaynak yazılır, yeşil
 * "Düşük risk" gösterilmez; "Eksikleri tamamla" aynı isteği use_cache: true
 * ile gönderir ve sonucu yerinde günceller (sahte saat, sahte API).
 */
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { ApiError } from "@/lib/api";
import { AnalyzePage } from "@/pages/AnalyzePage";
import type { EnrichmentDTO } from "@/types/api";

const api = vi.hoisted(() => ({ enrichSingle: vi.fn() }));
vi.mock("@/hooks/useProviderKeyStatus", () => ({
  useProviderKeyStatus: () => ({ state: { kind: "not-applicable" }, canAnalyze: true, reload: () => {} }),
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  enrichSingle: api.enrichSingle,
}));

const IOC = "198.51.100.7";

function result(over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc: IOC,
    ioc_type: "ipv4",
    risk: { score: 12, level: "LOW", verdict: "LOW", reasons: ["AbuseIPDB: düşük güven skoru"], evidence_status: "partial", unavailable_providers: ["VirusTotal"] },
    providers: [
      { name: "AbuseIPDB", status: "success", data_summary: { abuse_confidence_score: 10 } },
      { name: "VirusTotal", status: "rate_limited", data_summary: {} },
    ],
    mitre: [],
    meta: { audience: "everyday" },
    report_id: null,
    completion: {
      state: "pending",
      retryable: true,
      retry_after_seconds: 30,
      providers: [{ name: "VirusTotal", state: "pending", reason: "minute_limit", retry_after_seconds: 30, attempts: 0, max_attempts: 3 }],
    },
    ...over,
  };
}

const COMPLETE = result({
  risk: { score: 4, level: "LOW", verdict: "LOW", reasons: ["VirusTotal: 0/90"], evidence_status: "complete", no_known_threat: true },
  providers: [
    { name: "AbuseIPDB", status: "success", data_summary: { abuse_confidence_score: 10 } },
    { name: "VirusTotal", status: "success", data_summary: { malicious: 0 } },
  ],
  completion: null,
  report_id: "11111111-2222-4333-8444-555555555555",
});

function BUSY_429(): ApiError {
  return new ApiError("busy", 429, {
    type: "https://errors.ioc-enricher.local/lookup-busy",
    title: "Too many requests",
    status: 429,
    detail: "Bu IOC başka bir istekte sorgulanıyor; birazdan tekrar deneyin.",
    retry_after_seconds: 5,
  });
}

const auth: AuthContextValue = {
  status: "authenticated",
  user: { username: "u", role: "user" },
  login: async () => undefined,
  logout: async () => undefined,
  getAccessToken: () => null,
};

async function analyse() {
  render(
    <AuthContext.Provider value={auth}>
      <MemoryRouter>
        <AnalyzePage />
      </MemoryRouter>
    </AuthContext.Provider>,
  );
  fireEvent.change(screen.getByTestId("enrich-ioc"), { target: { value: IOC } });
  fireEvent.change(screen.getByTestId("enrich-report-format"), { target: { value: "json" } });
  fireEvent.click(screen.getByTestId("enrich-submit"));
  await tick(0);
}

async function tick(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

beforeEach(() => {
  vi.useFakeTimers();
  api.enrichSingle.mockReset();
});
afterEach(() => vi.useRealTimers());

describe("AnalyzePage — eksik provider", () => {
  it("eksik kaynağı yazar ve yeşil 'Düşük risk' göstermez", async () => {
    api.enrichSingle.mockResolvedValueOnce(result());
    await analyse();
    const notice = screen.getByTestId("completion-notice");
    expect(notice).toHaveTextContent("VirusTotal bekleniyor");
    expect(screen.getByTestId("verdict-hero")).not.toHaveTextContent("Düşük risk");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("VirusTotal bekleniyor");
  });

  it("'Eksikleri tamamla' bekleme bitince açılır ve aynı isteği use_cache: true ile gönderir", async () => {
    api.enrichSingle.mockResolvedValueOnce(result()).mockResolvedValueOnce(COMPLETE);
    await analyse();
    const button = screen.getByRole("button", { name: /Eksikleri tamamla/ });
    expect(button).toBeDisabled();
    await tick(30_000);
    expect(button).toBeEnabled();
    fireEvent.click(button);
    await tick(0);
    expect(api.enrichSingle).toHaveBeenCalledTimes(2);
    expect(api.enrichSingle.mock.calls[1][0]).toEqual({ ioc: IOC, ioc_type: "auto", use_cache: true, save_report_format: "json" });
    expect(screen.queryByTestId("completion-notice")).toBeNull();
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("Düşük risk");
  });

  it("tamamlama isteği hata verirse nedenini yazar ve sonucu korur", async () => {
    api.enrichSingle
      .mockResolvedValueOnce(result({ completion: { ...result().completion!, retry_after_seconds: 0 } }))
      .mockRejectedValueOnce(
        new ApiError("Too many", 429, { type: "about:blank", title: "Too Many Requests", status: 429, detail: "x", retry_after_seconds: 30 }),
      );
    await analyse();
    fireEvent.click(screen.getByRole("button", { name: /Eksikleri tamamla/ }));
    await tick(0);
    expect(screen.getByTestId("completion-notice")).toHaveTextContent(/30 saniye sonra/);
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent(IOC);
  });

  it("ilk analiz busy 429 alırsa 'birazdan tekrar deneyin' der", async () => {
    api.enrichSingle.mockRejectedValueOnce(BUSY_429());
    await analyse();
    expect(screen.getByRole("alert")).toHaveTextContent(/birazdan tekrar deneyin/);
  });

  it("'Eksikleri tamamla' busy 429 alırsa 'birazdan tekrar deneyin' der ve sonucu korur", async () => {
    api.enrichSingle
      .mockResolvedValueOnce(result({ completion: { ...result().completion!, retry_after_seconds: 0 } }))
      .mockRejectedValueOnce(BUSY_429());
    await analyse();
    fireEvent.click(screen.getByRole("button", { name: /Eksikleri tamamla/ }));
    await tick(0);
    expect(screen.getByTestId("completion-notice")).toHaveTextContent(/birazdan tekrar deneyin/);
    expect(screen.getByRole("button", { name: /Eksikleri tamamla/ })).toBeEnabled();
  });

  it("günlük kota tahminini öyle yazar", async () => {
    api.enrichSingle.mockResolvedValueOnce(
      result({
        completion: {
          state: "pending",
          retryable: true,
          retry_after_seconds: 3600,
          providers: [{ name: "VirusTotal", state: "pending", reason: "daily_quota", retry_after_seconds: 3600, attempts: 0, max_attempts: 3 }],
        },
      }),
    );
    await analyse();
    expect(screen.getByTestId("completion-notice")).toHaveTextContent(/günlük kota dolmuş olabilir/i);
  });

  it("tamamlanamayan kaynakta düğme göstermez, yeniden analizin kotadan düşeceğini söyler", async () => {
    api.enrichSingle.mockResolvedValueOnce(
      result({
        completion: {
          state: "failed",
          retryable: true,
          retry_after_seconds: null,
          providers: [{ name: "VirusTotal", state: "failed", reason: "attempts_exhausted", retry_after_seconds: null, attempts: 3, max_attempts: 3 }],
        },
      }),
    );
    await analyse();
    const notice = screen.getByTestId("completion-notice");
    expect(notice).toHaveTextContent("VirusTotal tamamlanamadı");
    expect(notice).toHaveTextContent(/Cache kullan/);
    expect(screen.queryByRole("button", { name: /Eksikleri tamamla/ })).toBeNull();
  });
});
