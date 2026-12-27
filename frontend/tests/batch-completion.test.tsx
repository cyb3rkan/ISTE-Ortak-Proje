/**
 * Toplu analizde eksik provider sonuçlarının tamamlanması (sahte saat, sahte API).
 *
 *  - İlk sonuçlar hemen görünür; bekleyen satır "VirusTotal bekleniyor" yazar ve yeşil "Düşük" görünmez.
 *  - Döngü "x / y tamamlandı", kalan süre, "Durdur" / "Devam et" gösterir.
 *  - Sayfadan çıkınca, yeni analiz başlayınca döngü durur; geç gelen yanıt yeni listeyi bozmaz.
 *  - 401/403'te durur ve nedenini yazar; günlük kotada sayaç yerine "günlük kota dolmuş olabilir" yazar.
 *  - Ekran okuyucuya yalnızca satır tamamlanınca bildirir.
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { BatchForm } from "@/components/batch/BatchForm";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { ApiError } from "@/lib/api";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";
import type { BatchEnrichRequest, BatchEnrichResponse, EnrichmentDTO, ProviderCompletionDTO } from "@/types/api";

const api = vi.hoisted(() => ({ enrichBatch: vi.fn(), enrichSingle: vi.fn(), getProviders: vi.fn() }));
vi.mock("@/hooks/useProviderKeyStatus", () => ({
  useProviderKeyStatus: () => ({ state: { kind: "not-applicable" }, canAnalyze: true, reload: () => {} }),
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  enrichBatch: api.enrichBatch,
  enrichSingle: api.enrichSingle,
  getProviders: api.getProviders,
}));

const IPS = ["45.33.32.1", "45.33.32.2", "45.33.32.3", "45.33.32.4", "45.33.32.5", "45.33.32.6"];

function vt(over: Partial<ProviderCompletionDTO> = {}): ProviderCompletionDTO {
  return { name: "VirusTotal", state: "pending", reason: "minute_limit", retry_after_seconds: 20, attempts: 0, max_attempts: 3, ...over };
}

function pendingRow(ioc: string, provider: ProviderCompletionDTO = vt()): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score: 12, level: "LOW", verdict: "LOW", reasons: [], evidence_status: "partial", unavailable_providers: [provider.name] },
    providers: [{ name: "AbuseIPDB", status: "success", data_summary: {} }],
    mitre: [],
    meta: {},
    completion: {
      state: provider.state,
      retryable: true,
      retry_after_seconds: provider.state === "pending" ? 20 : null,
      providers: [provider],
    },
    report_id: null,
  };
}

function doneRow(ioc: string): EnrichmentDTO {
  return { ...pendingRow(ioc), completion: null, risk: { score: 5, level: "LOW", verdict: "LOW", reasons: [], no_known_threat: true }, report_id: `rep-${ioc}` };
}

function completionSummary(over: Record<string, unknown> = {}) {
  return { pending: 0, failed: 0, daily_quota: 0, next_batch_size: 4, retry_after_seconds: 20, estimated_seconds: 0, ...over };
}

function firstResponse(results: EnrichmentDTO[], over: Record<string, unknown> = {}): BatchEnrichResponse {
  return {
    results,
    errors: [],
    summary: {
      total: results.length, unique: results.length, success: results.length, failed: 0, duplicates_removed: 0,
      completion: completionSummary({ pending: results.filter((r) => r.completion?.state === "pending").length, ...over }),
    },
  };
}

/** The fake server completes whatever a completion request carries. */
function completes(body: BatchEnrichRequest): BatchEnrichResponse {
  return { results: body.iocs.map(doneRow), errors: [], summary: { completion: completionSummary() } };
}

function auth(username = "u"): AuthContextValue {
  return {
    status: "authenticated",
    user: { username, role: "user" },
    login: async () => undefined,
    logout: async () => undefined,
    getAccessToken: () => null,
  };
}

function renderPage(username = "u") {
  const view = render(
    <AuthContext.Provider value={auth(username)}>
      <MemoryRouter>
        <BatchAnalyzePage />
      </MemoryRouter>
    </AuthContext.Provider>,
  );
  return view;
}

async function submit(iocs: string[]) {
  fireEvent.change(screen.getByRole("textbox"), { target: { value: iocs.join("\n") } });
  fireEvent.click(screen.getByTestId("batch-submit"));
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
}

async function tick(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

/** Completion requests only (the first call is the analysis itself). */
function completionCalls(): BatchEnrichRequest[] {
  return api.enrichBatch.mock.calls.slice(1).map((c) => c[0] as BatchEnrichRequest);
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-26T09:00:00Z"));
  api.enrichBatch.mockReset();
  api.enrichSingle.mockReset();
  api.getProviders.mockReset();
  api.getProviders.mockResolvedValue({
    ai_enabled: false,
    providers: [{ name: "VirusTotal", enabled: true, configured: true, status: "ready", requests_per_minute: 4 }],
  });
});
afterEach(() => vi.useRealTimers());

describe("BatchResultsTable — eksik provider satırları", () => {
  it("bekleyen ve tamamlanamayan VirusTotal satırı yeşil 'Düşük' göstermez", () => {
    render(
      <MemoryRouter>
        <BatchResultsTable
          results={[
            pendingRow("45.33.32.1"),
            pendingRow("45.33.32.2", vt({ state: "failed", reason: "attempts_exhausted", retry_after_seconds: null, attempts: 3 })),
          ]}
          errors={[]}
        />
      </MemoryRouter>,
    );
    const rows = screen.getAllByRole("row").slice(1);
    expect(within(rows[0]).getByText("VirusTotal bekleniyor")).toBeInTheDocument();
    expect(within(rows[1]).getByText("VirusTotal tamamlanamadı")).toBeInTheDocument();
    for (const r of rows) {
      expect(within(r).queryByText("LOW")).toBeNull();
      expect(within(r).queryByText(/Düşük/)).toBeNull();
    }
  });

  it("dar ekranda kısa etiket görünür, ekran okuyucu tam metni okur", () => {
    render(
      <MemoryRouter>
        <BatchResultsTable
          results={[
            pendingRow("45.33.32.1"),
            pendingRow("45.33.32.2", vt({ state: "failed", reason: "attempts_exhausted", retry_after_seconds: null, attempts: 3 })),
          ]}
          errors={[]}
        />
      </MemoryRouter>,
    );
    const rows = screen.getAllByRole("row").slice(1);
    for (const [r, short, full] of [
      [rows[0], "VT bekliyor", "VirusTotal bekleniyor"],
      [rows[1], "VT eksik", "VirusTotal tamamlanamadı"],
    ] as const) {
      // The short text is for the eye only (shown below sm); the full text is
      // read out everywhere and shown from sm up.
      const shortEl = within(r).getByText(short);
      expect(shortEl).toHaveAttribute("aria-hidden", "true");
      expect(shortEl).toHaveClass("sm:hidden");
      const fullEl = within(r).getByText(full);
      expect(fullEl).not.toHaveAttribute("aria-hidden");
      expect(fullEl).toHaveClass("sr-only", "sm:not-sr-only");
    }
  });

  it("'Düşük' filtresi bekleyen satırı göstermez, 'Eksik' filtresi gösterir", async () => {
    vi.useRealTimers();
    render(
      <MemoryRouter>
        <BatchResultsTable results={[pendingRow("45.33.32.1"), doneRow("45.33.32.2")]} errors={[]} />
      </MemoryRouter>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Düşük" }));
    expect(screen.queryByText("45.33.32.1")).toBeNull();
    expect(screen.getByText("45.33.32.2")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Eksik" }));
    expect(screen.getByText("45.33.32.1")).toBeInTheDocument();
    expect(screen.queryByText("45.33.32.2")).toBeNull();
  });

  it("yalnızca ek bir kaynak eksikse seviye kalır, satır küçük bir notla belirtilir", () => {
    render(
      <MemoryRouter>
        <BatchResultsTable results={[pendingRow("45.33.32.1", vt({ name: "Shodan" }))]} errors={[]} />
      </MemoryRouter>,
    );
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText("LOW")).toBeInTheDocument();
    const note = within(row).getByText("Shodan bekleniyor");
    expect(note).toHaveAttribute("data-completion", "minor");
  });
});

describe("BatchForm — başlamadan önce tahmin", () => {
  it("VirusTotal hızıyla tahmini süreyi gösterir (50 IOC → 12 dk)", () => {
    render(<BatchForm onSubmit={() => {}} submitting={false} vtRequestsPerMinute={4} />);
    const fifty = Array.from({ length: 50 }, (_, i) => `45.33.32.${i + 1}`);
    fireEvent.change(screen.getByRole("textbox"), { target: { value: fifty.join("\n") } });
    expect(screen.getByTestId("batch-estimate")).toHaveTextContent("12 dk");
  });

  it("tek dakikaya sığan listede tahmin göstermez", () => {
    render(<BatchForm onSubmit={() => {}} submitting={false} vtRequestsPerMinute={4} />);
    fireEvent.change(screen.getByRole("textbox"), { target: { value: IPS.slice(0, 4).join("\n") } });
    expect(screen.queryByTestId("batch-estimate")).toBeNull();
  });
});

describe("BatchAnalyzePage — tamamlama döngüsü", () => {
  it("ilk sonuçları hemen gösterir, sonra eksikleri use_cache: true ile tamamlar", async () => {
    api.enrichBatch.mockResolvedValueOnce(firstResponse(IPS.map((ip) => pendingRow(ip))));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(IPS);

    expect(screen.getAllByText("VirusTotal bekleniyor")).toHaveLength(6);
    const progress = screen.getByTestId("completion-progress");
    expect(progress).toHaveTextContent("0 / 6 tamamlandı");
    expect(progress).toHaveTextContent(/Kalan süre: ~/);
    expect(within(progress).getByRole("button", { name: "Durdur" })).toBeInTheDocument();

    await tick(20_000);
    expect(completionCalls()).toHaveLength(1);
    expect(completionCalls()[0]).toMatchObject({ iocs: IPS.slice(0, 4), use_cache: true, ioc_type: "auto" });
    expect(progress).toHaveTextContent("4 / 6 tamamlandı");

    await tick(20_000);
    expect(completionCalls()[1].iocs).toEqual(IPS.slice(4));
    expect(progress).toHaveTextContent("6 / 6 tamamlandı");
    expect(screen.queryByText("VirusTotal bekleniyor")).toBeNull();
    expect(progress).toHaveTextContent(/tamamlandı/);
    expect(within(progress).queryByRole("button", { name: "Durdur" })).toBeNull();
    // Each completed row shows only its newest report link.
    expect(screen.getAllByRole("link", { name: "görüntüle" })).toHaveLength(6);
  });

  it("'Durdur' bekleyen isteği iptal eder, 'Devam et' kalan süreyi bekleyip sürdürür", async () => {
    api.enrichBatch.mockResolvedValueOnce(firstResponse(IPS.map((ip) => pendingRow(ip))));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(IPS);

    await tick(5_000);
    fireEvent.click(screen.getByRole("button", { name: "Durdur" }));
    await tick(120_000);
    expect(completionCalls()).toHaveLength(0);
    expect(screen.getByTestId("completion-progress")).toHaveTextContent(/durduruldu/i);

    fireEvent.click(screen.getByRole("button", { name: "Devam et" }));
    await tick(0);
    expect(completionCalls()).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Durdur" })).toBeInTheDocument();
  });

  it("sayfadan çıkınca döngü durur", async () => {
    api.enrichBatch.mockResolvedValueOnce(firstResponse(IPS.map((ip) => pendingRow(ip))));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    const view = renderPage();
    await submit(IPS);
    view.unmount();
    await tick(10 * 60_000);
    expect(completionCalls()).toHaveLength(0);
  });

  it("çıkış yapınca (oturumdaki kullanıcı değişince) döngü durur", async () => {
    api.enrichBatch.mockResolvedValueOnce(firstResponse(IPS.map((ip) => pendingRow(ip))));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    const view = renderPage("u");
    await submit(IPS);
    view.rerender(
      <AuthContext.Provider value={{ ...auth("u"), status: "anonymous", user: null }}>
        <MemoryRouter>
          <BatchAnalyzePage />
        </MemoryRouter>
      </AuthContext.Provider>,
    );
    await tick(10 * 60_000);
    expect(completionCalls()).toHaveLength(0);
  });

  it("yeni analiz eski döngüyü durdurur; geç gelen eski yanıt yeni listeyi bozmaz", async () => {
    let releaseOld!: () => void;
    api.enrichBatch
      .mockResolvedValueOnce(firstResponse(IPS.slice(0, 2).map((ip) => pendingRow(ip))))
      .mockImplementationOnce(
        (body: BatchEnrichRequest) => new Promise<BatchEnrichResponse>((resolve) => (releaseOld = () => resolve(completes(body)))),
      )
      .mockResolvedValueOnce(firstResponse([pendingRow("198.51.100.7")], { retry_after_seconds: 600 }));
    renderPage();
    await submit(IPS.slice(0, 2));
    await tick(20_000); // the old completion request is in flight
    expect(api.enrichBatch).toHaveBeenCalledTimes(2);

    await submit(["198.51.100.7"]);
    expect(screen.getByRole("cell", { name: /^198\.51\.100\.7 ipv4/ })).toBeInTheDocument();
    await act(async () => {
      releaseOld();
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(screen.queryByRole("cell", { name: "45.33.32.1" })).toBeNull();
    expect(screen.getByRole("cell", { name: /^198\.51\.100\.7 ipv4/ })).toBeInTheDocument();
    expect(screen.getByTestId("completion-progress")).toHaveTextContent("0 / 1 tamamlandı");
  });

  it("429 yanıtında bekler ve sürdürür", async () => {
    api.enrichBatch
      .mockResolvedValueOnce(firstResponse(IPS.slice(0, 2).map((ip) => pendingRow(ip))))
      .mockRejectedValueOnce(
        new ApiError("Too many", 429, { type: "about:blank", title: "Too Many Requests", status: 429, detail: "x", retry_after_seconds: 40 }),
      )
      .mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(IPS.slice(0, 2));
    await tick(20_000);
    expect(completionCalls()).toHaveLength(1);
    await tick(39_000);
    expect(completionCalls()).toHaveLength(1);
    await tick(1_000);
    expect(completionCalls()).toHaveLength(2);
    expect(screen.getByTestId("completion-progress")).toHaveTextContent("2 / 2 tamamlandı");
  });

  it.each([
    [401, "Oturumunuzun süresi doldu; yeniden giriş yapın."],
    [403, "Analiz için doğrulanmış bir provider API key'i gerekli."],
  ])("%i yanıtında durur ve nedenini yazar", async (status, detail) => {
    api.enrichBatch
      .mockResolvedValueOnce(firstResponse(IPS.slice(0, 2).map((ip) => pendingRow(ip))))
      .mockRejectedValue(new ApiError(detail, status, { type: "about:blank", title: "x", status, detail }));
    renderPage();
    await submit(IPS.slice(0, 2));
    await tick(20_000);
    const progress = screen.getByTestId("completion-progress");
    expect(within(progress).getByRole("alert")).toHaveTextContent(detail);
    await tick(10 * 60_000);
    expect(completionCalls()).toHaveLength(1);
  });

  it("günlük kota beklenirken sayaç yerine 'günlük kota dolmuş olabilir' yazar ve 'Durdur' çalışır", async () => {
    const daily = vt({ reason: "daily_quota", retry_after_seconds: 3600 });
    api.enrichBatch.mockResolvedValueOnce(
      firstResponse([pendingRow("45.33.32.1", daily)], { daily_quota: 1, retry_after_seconds: 3600, estimated_seconds: null }),
    );
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(["45.33.32.1"]);
    const progress = screen.getByTestId("completion-progress");
    expect(progress).toHaveTextContent(/günlük kota dolmuş olabilir/i);
    expect(progress).not.toHaveTextContent(/Kalan süre/);
    fireEvent.click(within(progress).getByRole("button", { name: "Durdur" }));
    await tick(2 * 3_600_000);
    expect(completionCalls()).toHaveLength(0);
  });

  it("ekran okuyucuya her saniye değil, yalnızca satır tamamlanınca bildirir", async () => {
    api.enrichBatch.mockResolvedValueOnce(firstResponse(IPS.map((ip) => pendingRow(ip))));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(IPS);
    const live = screen.getByTestId("completion-live");
    expect(live).toHaveAttribute("aria-live", "polite");
    const before = live.textContent;
    await tick(5_000); // the visible countdown moved
    expect(live.textContent).toBe(before);
    await tick(15_000); // four rows completed
    expect(live).toHaveTextContent("4 / 6 tamamlandı");
    // The ticking countdown is not inside a live region.
    const ticking = screen.getByTestId("completion-next");
    expect(ticking.closest("[aria-live]")).toBeNull();
  });

  it("'busy' IOC'yi başarısız göstermez, bekleyen sayar ve sıradaki istekle yeniden gönderir", async () => {
    api.enrichBatch.mockResolvedValueOnce({
      ...firstResponse([pendingRow("45.33.32.1")]),
      errors: [{ ioc: "45.33.32.9", error_type: "busy", message: "Another request is looking this IOC up." }],
    });
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => completes(body));
    renderPage();
    await submit(["45.33.32.1", "45.33.32.9"]);
    expect(screen.queryByText(/Başarısız kayıtlar/)).toBeNull();
    const queued = screen.getByTestId("queued-list");
    expect(within(queued).getByText("45.33.32.9")).toBeInTheDocument();
    expect(within(queued).getByText(/sırada bekliyor/)).toBeInTheDocument();
    const progress = screen.getByTestId("completion-progress");
    expect(progress).toHaveTextContent("0 / 2 tamamlandı");
    expect(progress).toHaveTextContent(/sırada bekliyor/);

    await tick(20_000);
    expect(completionCalls()[0].iocs).toEqual(["45.33.32.1", "45.33.32.9"]);
    expect(progress).toHaveTextContent("2 / 2 tamamlandı");
    expect(screen.getByRole("cell", { name: /^45\.33\.32\.9 ipv4/ })).toBeInTheDocument();
    expect(screen.queryByTestId("queued-list")).toBeNull();
  });

  it("tamamlama isteğinde busy gelen satır 'Başarısız' görünmez, 'sırada bekliyor' notu alır ve yeniden gönderilir", async () => {
    let calls = 0;
    api.enrichBatch.mockResolvedValueOnce(firstResponse([pendingRow("45.33.32.1")]));
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest) => {
      calls += 1;
      if (calls === 1) {
        return { results: [], errors: body.iocs.map((ioc) => ({ ioc, error_type: "busy", message: "busy" })), summary: { completion: completionSummary({ pending: 1 }) } };
      }
      return completes(body);
    });
    renderPage();
    await submit(["45.33.32.1"]);
    await tick(20_000);
    const row = screen.getAllByRole("row")[1];
    expect(within(row).getByText(/sırada bekliyor/)).toBeInTheDocument();
    expect(screen.queryByText(/Başarısız kayıtlar/)).toBeNull();
    await tick(20_000);
    expect(completionCalls()).toHaveLength(2);
    expect(screen.getByTestId("completion-progress")).toHaveTextContent("1 / 1 tamamlandı");
    expect(within(screen.getAllByRole("row")[1]).queryByText(/sırada bekliyor/)).toBeNull();
  });

  it("üst üste 5 kez busy gelen IOC'de durur, elle 'Yeniden dene' düğmesi gösterir; diğerleri sürer", async () => {
    let busyFor = true;
    api.enrichBatch.mockResolvedValueOnce({
      ...firstResponse([pendingRow("45.33.32.1"), pendingRow("45.33.32.2")]),
      errors: [{ ioc: "45.33.32.9", error_type: "busy", message: "busy" }],
    });
    api.enrichBatch.mockImplementation(async (body: BatchEnrichRequest): Promise<BatchEnrichResponse> => {
      const busy: string[] = busyFor ? body.iocs.filter((ioc) => ioc === "45.33.32.9") : [];
      const rest = { iocs: body.iocs.filter((ioc) => !busy.includes(ioc)) } as BatchEnrichRequest;
      return {
        ...completes(rest),
        errors: busy.map((ioc) => ({ ioc, error_type: "busy", message: "busy" })),
      };
    });
    renderPage();
    await submit(["45.33.32.1", "45.33.32.2", "45.33.32.9"]);
    // 1st busy came with the analysis; four more from the loop make five in a row.
    await tick(20 * 60_000);
    const sent = completionCalls().filter((b) => b.iocs.includes("45.33.32.9"));
    expect(sent).toHaveLength(4);
    const queued = screen.getByTestId("queued-list");
    expect(queued).toHaveTextContent(/5 kez/);
    const retry = within(queued).getByRole("button", { name: "45.33.32.9 için yeniden dene" });
    expect(screen.getByTestId("completion-progress")).toHaveTextContent("2 / 3 tamamlandı");
    expect(screen.getByTestId("completion-progress")).toHaveTextContent(/elle/);
    expect(screen.queryByText(/Başarısız kayıtlar/)).toBeNull();

    // Manual retry: the IOC goes out again and its answer joins the list.
    busyFor = false;
    const before = completionCalls().length;
    fireEvent.click(retry);
    await tick(20_000);
    expect(completionCalls().length).toBe(before + 1);
    expect(completionCalls()[before].iocs).toEqual(["45.33.32.9"]);
    expect(screen.getByRole("cell", { name: /^45\.33\.32\.9 ipv4/ })).toBeInTheDocument();
    expect(screen.queryByTestId("queued-list")).toBeNull();
    expect(screen.getByTestId("completion-progress")).toHaveTextContent("3 / 3 tamamlandı");
  });

  it("önbellek kapalıysa döngüyü başlatmaz ve nedenini söyler", async () => {
    const row = pendingRow("45.33.32.1");
    row.completion = { ...row.completion!, retryable: false };
    api.enrichBatch.mockResolvedValueOnce(firstResponse([row]));
    renderPage();
    await submit(["45.33.32.1"]);
    expect(screen.getByTestId("completion-progress")).toHaveTextContent(/önbellek kapalı/i);
    await tick(10 * 60_000);
    expect(completionCalls()).toHaveLength(0);
  });
});
