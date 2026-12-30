/**
 * "Yapay zekâ yorumu al": tekli sonuç, toplu detay ve rapor sayfası (sahte
 * fetch). Yorum yalnızca kendi raporuna yazılır, /enrich yeniden çağrılmaz,
 * hak bilgisi her yanıttan güncellenir ve hiçbir şey tarayıcıda saklanmaz.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthUser } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { batchToCsv } from "@/lib/batchExport";
import { AnalyzePage } from "@/pages/AnalyzePage";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";
import { ReportPage } from "@/pages/ReportPage";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

import { MANAGER, SYSTEM, json, problem, session, stubApi, type Reply } from "./support/adminHarness";

vi.mock("@/lib/config", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/config")>();
  return { ...real, config: { ...real.config, authMode: "jwt" } };
});
vi.mock("@/lib/download", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/download")>()),
  downloadTextFile: vi.fn(),
}));

const USER: AuthUser = { username: "ayse", role: "user", email: "a@example.com", email_verified: true };
const SOC: AuthUser = { ...USER, role: "analyst" };
const R1 = "11111111-1111-4111-8111-111111111111";
const R2 = "22222222-2222-4222-8222-222222222222";
const RESETS = "2027-01-01T00:00:00Z";
const quota = (remaining: number, limit = 10) => ({ limit, used: limit - remaining, remaining, resets_at: RESETS });

function analysis(over: Partial<AIAnalysisDTO> = {}): AIAnalysisDTO {
  return {
    summary: "Kural metni", key_findings: [], recommendations: [], analyst_note: "", detection_confidence: 0.5,
    ai_confidence: 0, requires_human_review: false, why_malicious: [], why_benign: [], weak_signals: [],
    prioritized_recommendations: [], tags: [], confidence: 0, audit_trail: null, source: "deterministic", ...over,
  };
}
const AI = (summary = "Model yorumu", over: Partial<AIAnalysisDTO> = {}) => analysis({ source: "ai", summary, ...over });

function result(ioc: string, reportId: string | null, over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc, ioc_type: "ipv4",
    risk: { score: 72, level: "HIGH", verdict: "HIGH", reasons: ["Kural gerekçesi"], evidence_status: "complete" },
    providers: [{ name: "VirusTotal", status: "success", data_summary: { malicious: 9 } }],
    mitre: [], ai_analysis: analysis(), meta: {}, report_id: reportId, ...over,
  };
}
const KEYS = json({
  encryption_configured: true,
  keys: [{ provider: "virustotal", name: "VirusTotal", status: "verified", last4: null, updated_at: null, checked_at: null, server_key_configured: false }],
});
const comment = (over: object = {}) => json({ report_id: R1, ai_analysis: AI(), reused: false, saved: true, quota: quota(6), ...over });
const POST1 = `POST /reports/${R1}/ai-comment`;

function api(routes: Record<string, Reply>) {
  return stubApi({
    "GET /me/provider-keys": KEYS,
    "GET /me/provider-usage": json({ providers: [] }),
    "GET /providers": json({ providers: [], ai_enabled: true }),
    "GET /me/ai-quota": json({ available: true, quota: quota(7) }),
    ...routes,
  });
}
function deferred() {
  let resolve!: (r: Response) => void;
  const promise = new Promise<Response>((r) => (resolve = r));
  return { promise, resolve };
}

const tree = (user: AuthUser | null, path: string) => (
  <MemoryRouter initialEntries={[path]}>
    <AuthContext.Provider value={session(user)}>
      <Routes>
        <Route path="/analyze" element={<AnalyzePage />} />
        <Route path="/analyze/batch" element={<BatchAnalyzePage />} />
        <Route path="/reports/:reportId" element={<ReportPage />} />
      </Routes>
    </AuthContext.Provider>
  </MemoryRouter>
);
const open = (user: AuthUser | null, path: string) => {
  const view = render(tree(user, path));
  return { ...view, become: (next: AuthUser | null) => view.rerender(tree(next, path)) };
};

async function analyse(ioc = "198.51.100.7") {
  await waitFor(() => expect(screen.getByTestId("enrich-submit")).toBeEnabled());
  fireEvent.change(screen.getByTestId("enrich-ioc"), { target: { value: ioc } });
  await userEvent.click(screen.getByTestId("enrich-submit"));
  await waitFor(() => expect(screen.getByTestId("verdict-hero")).toHaveTextContent(ioc));
}
const card = () => screen.getByTestId("ai-comment");
const ask = () => within(card()).getByRole("button");

beforeEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
});
afterEach(() => vi.unstubAllGlobals());

describe("tekli sonuç", () => {
  it("kural metnini yapay zekâ diye göstermez; yorum gelince yenilemeden yerini alır, skor değişmez", async () => {
    const wait = deferred();
    const { calls } = api({ "POST /enrich": json(result("198.51.100.7", R1)), [POST1]: () => wait.promise });
    open(SOC, "/analyze");
    await analyse();
    expect(JSON.parse(String(calls("POST /enrich")[0].init.body)).save_report_format).toBe("json");
    expect(await screen.findByText("Bugün 7/10 hak kaldı")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Kural tabanlı özet" })).toBeInTheDocument();
    expect(screen.queryByTestId("ai-source-badge")).toHaveAttribute("data-source", "deterministic");

    expect(ask()).toHaveTextContent("Yapay zekâ yorumu al");
    fireEvent.click(ask());
    fireEvent.click(ask()); // a double click sends one request
    expect(card()).toHaveAttribute("data-state", "writing");
    expect(ask()).toHaveTextContent("Hazırlanıyor…");
    await act(async () => wait.resolve(comment()));

    await waitFor(() => expect(card()).toHaveAttribute("data-state", "written"));
    expect(screen.getByTestId("verdict-sentence")).toHaveTextContent("Model yorumu");
    expect(screen.queryByText("Kural metni")).not.toBeInTheDocument();
    expect(screen.getByTestId("ai-source-badge")).toHaveTextContent("Yapay zekâ");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("Yüksek risk");
    expect(screen.getByRole("img", { name: "Risk skoru 72/100" })).toBeInTheDocument();
    expect(screen.getByText("Bugün 6/10 hak kaldı")).toBeInTheDocument();
    expect(calls(POST1)).toHaveLength(1);
    expect(calls("POST /enrich")).toHaveLength(1);
  });

  it("başka IOC'ye geçilince geç gelen yorum yeni sonuca yazılmaz", async () => {
    const wait = deferred();
    const answers = [result("198.51.100.7", R1), result("203.0.113.9", R2)];
    api({ "POST /enrich": () => json(answers.shift()), [POST1]: () => wait.promise });
    open(USER, "/analyze");
    await analyse();
    fireEvent.click(ask());
    await analyse("203.0.113.9");
    await act(async () => wait.resolve(comment()));
    expect(card()).toHaveAttribute("data-state", "ready");
    expect(document.body).not.toHaveTextContent("Model yorumu");
    expect(screen.getByText("Bugün 6/10 hak kaldı")).toBeInTheDocument();
  });

  it("rapor kaydedilemediyse düğme pasiftir ve nedenini söyler", async () => {
    api({ "POST /enrich": json(result("198.51.100.7", null)) });
    open(USER, "/analyze");
    await analyse();
    expect(ask()).toBeDisabled();
    expect(card()).toHaveTextContent("raporu kaydedilemediği için");
  });

  it("eksik kaynak varken yeni raporun yorumu taşımayacağını söyler, engellemez", async () => {
    api({
      "POST /enrich": json(result("198.51.100.7", R1, {
        completion: { state: "pending", retryable: true, retry_after_seconds: 30, providers: [{ name: "Shodan", state: "pending", reason: "minute_limit" }] },
      })),
    });
    open(USER, "/analyze");
    await analyse();
    expect(card()).toHaveTextContent("yorum ona taşınmaz");
    expect(ask()).toBeEnabled();
  });

  it.each([
    ["ai-provider-rate-limited", 503, /şu an yoğun/, {}],
    ["ai-key-invalid", 503, /Sistem Yöneticisi/, {}],
    ["ai-unreachable", 503, /ulaşılamadı/, {}],
    ["ai-answer-invalid", 502, "Bir hak kullanıldı (sunucu metni).", {}],
    ["ai-in-progress", 409, /hâlâ hazırlanıyor/, { retry_after_seconds: 5 }],
    ["ai-report-format", 409, /yalnızca JSON/, {}],
    ["ai-insufficient-data", 409, /provider verisi yok/, {}],
    ["ai-user-limit", 429, /hakkınız doldu.*yenilenir/, { quota: quota(0), retry_after_seconds: 900 }],
    ["ai-server-limit", 429, /Sunucunun bugünkü yorum hakkı doldu.*yenilenir/, { retry_after_seconds: 900 }],
    ["ai-disabled", 503, /kapalı.*yenilenir/, {}],
    ["rate-limit", 429, /sonra tekrar deneyin/, { retry_after_seconds: 20 }],
  ])("%s için kısa metin gösterir ve yanıttaki hakkı kullanır", async (code, status, text, extra) => {
    api({
      "POST /enrich": json(result("198.51.100.7", R1)),
      [POST1]: problem(code, status, "Bir hak kullanıldı (sunucu metni).", { quota: quota(3), ...extra }),
    });
    open(USER, "/analyze");
    await analyse();
    await screen.findByText("Bugün 7/10 hak kaldı");
    fireEvent.click(ask());
    const alert = await within(card()).findByRole("alert");
    expect(alert).toHaveTextContent(text);
    const left = code === "ai-user-limit" ? 0 : 3;
    expect(screen.getByText(`Bugün ${left}/10 hak kaldı`)).toBeInTheDocument();
    const usable = ["ai-provider-rate-limited", "ai-key-invalid", "ai-unreachable", "ai-answer-invalid"].includes(code);
    expect((ask() as HTMLButtonElement).disabled).toBe(!usable);
    expect(screen.getByTestId("everyday-ai-unavailable")).toBeInTheDocument(); // the rule-based text stays
  });

  it("yanıt gelmezse hakkı yeniden okur ve yorumun yazılmış olabileceğini söyler", async () => {
    const { calls } = api({
      "POST /enrich": json(result("198.51.100.7", R1)),
      [POST1]: () => Promise.reject(new TypeError("network")),
    });
    open(USER, "/analyze");
    await analyse();
    fireEvent.click(ask());
    expect(await within(card()).findByRole("alert")).toHaveTextContent("yazılmış olabilir");
    expect(calls("GET /me/ai-quota")).toHaveLength(2);
  });

  it("saved: false ise yorumun kaydedilemediğini söyler ve depoya bir şey yazmaz", async () => {
    api({ "POST /enrich": json(result("198.51.100.7", R1)), [POST1]: comment({ saved: false }) });
    open(USER, "/analyze");
    await analyse();
    fireEvent.click(ask());
    expect(await screen.findByText(/rapora kaydedilemedi/)).toBeInTheDocument();
    const stored = JSON.stringify({ ...window.localStorage }) + JSON.stringify({ ...window.sessionStorage });
    expect(stored).not.toContain("Model yorumu");
    expect(stored).not.toContain(R1);
  });

  it("hesap değişince yorum silinir, yoldaki yanıt da yazılmaz", async () => {
    const wait = deferred();
    const answers: Reply[] = [() => comment(), () => wait.promise];
    api({
      "POST /enrich": json(result("198.51.100.7", R1)),
      [POST1]: (u, i) => (answers.shift() as (a: URL, b: RequestInit) => Response)(u, i),
    });
    const { become } = open(USER, "/analyze");
    await analyse();
    fireEvent.click(ask());
    await screen.findAllByText("Model yorumu");
    become({ ...USER, username: "baska" });
    await waitFor(() => expect(document.body).not.toHaveTextContent("Model yorumu"));
    fireEvent.click(ask());
    become(USER);
    await act(async () => wait.resolve(comment()));
    expect(document.body).not.toHaveTextContent("Model yorumu");
  });

  it("yorum düz metindir", async () => {
    api({ "POST /enrich": json(result("198.51.100.7", R1)), [POST1]: comment({ ai_analysis: AI("<img src=x onerror=alert(1)>") }) });
    const { container } = open(USER, "/analyze");
    await analyse();
    fireEvent.click(ask());
    await waitFor(() => expect(screen.getByTestId("verdict-sentence")).toHaveTextContent("<img src=x"));
    expect(container.querySelector("img[src='x']")).toBeNull();
  });
});

describe("hak ve kapalı durum", () => {
  it.each([
    ["hak bitince", { available: true, quota: quota(0) }, "Bugünkü yorum hakkınız doldu."],
    ["yapay zekâ kapalıyken", { available: false, quota: quota(5) }, "Yapay zekâ yorumu şu anda kapalı."],
  ])("%s düğme pasiftir, nedeni ve yerel yenilenme saati yazar", async (_n, body, text) => {
    api({ "GET /me/ai-quota": json(body), "POST /enrich": json(result("198.51.100.7", R1)) });
    open(USER, "/analyze");
    await analyse();
    const local = new Date(RESETS).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
    await waitFor(() => expect(card()).toHaveTextContent(text));
    expect(card()).toHaveTextContent(new RegExp(`${local} yenilenir`));
    expect(ask()).toBeDisabled();
  });

  it("hak okunamazsa sayfa bozulmaz; sayı yazılmaz, düğme açık kalır", async () => {
    api({ "GET /me/ai-quota": problem("authentication-unavailable", 503), "POST /enrich": json(result("198.51.100.7", R1)) });
    open(USER, "/analyze");
    await analyse();
    expect(ask()).toBeEnabled();
    expect(screen.queryByTestId("ai-quota")).not.toBeInTheDocument();
  });
});

describe("kayıtlı rapor sayfası", () => {
  const stored = (over: object = {}, format = "json") => json({
    report_id: R1, format, metadata: {}, created_at: null,
    content: format === "json" ? { ...result("198.51.100.7", null), ...over } : "# Rapor",
  });

  it("yorumu ekler; ham içerik de aynı yorumu taşır", async () => {
    api({ [`GET /reports/${R1}`]: stored(), [POST1]: comment() });
    open(SOC, `/reports/${R1}`);
    await screen.findByTestId("analyst-report");
    fireEvent.click(ask());
    await waitFor(() => expect(card()).toHaveAttribute("data-state", "written"));
    await userEvent.click(screen.getByRole("button", { name: "Ham içeriği göster" }));
    expect(screen.getByText(/"summary": "Model yorumu"/)).toBeInTheDocument();
  });

  it("kayıtlı yorum, hak bitmiş ve yapay zekâ kapalıyken de okunur", async () => {
    api({ [`GET /reports/${R1}`]: stored({ ai_analysis: AI() }), "GET /me/ai-quota": json({ available: false, quota: quota(0) }) });
    open(USER, `/reports/${R1}`);
    expect(await screen.findByText("Model yorumu")).toBeInTheDocument();
    expect(within(card()).queryByRole("button")).not.toBeInTheDocument();
  });

  it.each([[SOC], [USER]])("markdown raporda düğme yerine nedenini yazar", async (user) => {
    api({ [`GET /reports/${R1}`]: stored({}, "markdown") });
    open(user, `/reports/${R1}`);
    expect(await screen.findByTestId("ai-comment-format")).toHaveTextContent("yalnızca JSON raporlara eklenir");
    expect(screen.queryByTestId("ai-comment")).not.toBeInTheDocument();
  });

  it.each([["Yönetici", MANAGER], ["Sistem Yöneticisi", SYSTEM]])("%s düğmeyi görmez, hak sorulmaz", async (_n, user) => {
    const { calls } = api({ [`GET /reports/${R1}`]: stored() });
    open(user, `/reports/${R1}`);
    await screen.findByTestId("analyst-report");
    expect(screen.queryByTestId("ai-comment")).not.toBeInTheDocument();
    expect(calls("GET /me/ai-quota")).toHaveLength(0);
  });
});

describe("toplu analiz", () => {
  async function batch(results: EnrichmentDTO[], routes: Record<string, Reply> = {}) {
    const mock = api({
      "POST /enrich/batch": json({ results, errors: [], summary: { total: results.length, unique: results.length, success: results.length, failed: 0 } }),
      ...routes,
    });
    open(SOC, "/analyze/batch");
    await waitFor(() => expect(screen.getByTestId("batch-submit")).toBeEnabled());
    fireEvent.change(screen.getByRole("textbox"), { target: { value: results.map((r) => r.ioc).join("\n") } });
    await userEvent.click(screen.getByTestId("batch-submit"));
    await screen.findByText("Toplu Sonuçlar");
    return mock;
  }

  it("inceleme uyarısı satırda, detayda ve dışa aktarmada aynı görünür; skor ve seçim değişmez", async () => {
    const { downloadTextFile } = await import("@/lib/download");
    const rows = [result("198.51.100.7", R1), result("203.0.113.9", R2)];
    const { calls } = await batch(rows, { [POST1]: comment({ ai_analysis: AI("Model yorumu", { requires_human_review: true }) }) });
    expect(JSON.parse(String(calls("POST /enrich/batch")[0].init.body)).save_report_format).toBe("json");
    const reviewed = () => batchToCsv(rows, []).split("\r\n")[1].split(",")[8];
    expect(reviewed()).toBe("no");

    const boxes = screen.getAllByRole("checkbox", { name: /203\.0\.113\.9/ });
    await userEvent.click(boxes[0]);
    await userEvent.click(screen.getByRole("button", { name: /198\.51\.100\.7 için detaylı/i }));
    const outside = screen.getByRole("textbox");
    fireEvent.click(ask());
    outside.focus();
    await waitFor(() => expect(card()).toHaveAttribute("data-state", "written"));
    expect(outside).toHaveFocus(); // the arriving comment does not move the focus
    expect(boxes[0]).toBeChecked();
    expect(within(screen.getByTestId("batch-detail-panel")).getByTestId("human-review-banner")).toBeInTheDocument();
    const row = screen.getByRole("button", { name: /198\.51\.100\.7 için detaylı/i }).closest("tr")!;
    expect(row).toHaveTextContent(/inceleme/i);
    expect(row).toHaveTextContent("72");

    await userEvent.click(screen.getByRole("button", { name: /CSV/ }));
    const csv = String(vi.mocked(downloadTextFile).mock.calls.at(-1)![1]).split("\r\n");
    const line = csv.find((l) => l.startsWith("198.51.100.7"))!.split(",");
    expect([line[2], line[3], line[8]]).toEqual(["HIGH", "72", "yes"]);
    await userEvent.click(screen.getByRole("button", { name: /JSON/ }));
    const file = JSON.parse(String(vi.mocked(downloadTextFile).mock.calls.at(-1)![1]));
    expect(file.results.find((r: EnrichmentDTO) => r.report_id === R1).ai_analysis.summary).toBe("Model yorumu");
  });

  it("'Raporu kaydet' yalnızca rapor yoksa görünür, bedelini söyler ve satırı gelen sonuçla değiştirir", async () => {
    await batch([result("198.51.100.7", null)], {
      "POST /enrich": json(result("198.51.100.7", R1, { risk: { score: 41, level: "MEDIUM", verdict: "MEDIUM", reasons: [], evidence_status: "complete" } })),
    });
    await userEvent.click(screen.getByRole("button", { name: /için detaylı/i }));
    const panel = screen.getByTestId("batch-detail-panel");
    expect(panel).toHaveTextContent("yeni bir analiz yapar: provider kotası harcayabilir");
    expect(ask()).toBeDisabled();
    await userEvent.click(within(panel).getByRole("button", { name: "Raporu kaydet" }));
    expect(await within(panel).findByRole("link", { name: "Kaydedilen raporu aç" })).toHaveAttribute("href", `/reports/${R1}`);
    expect(within(panel).queryByRole("button", { name: "Raporu kaydet" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /için detaylı/i }).closest("tr")).toHaveTextContent("41");
    expect(ask()).toBeEnabled();
  });
});
