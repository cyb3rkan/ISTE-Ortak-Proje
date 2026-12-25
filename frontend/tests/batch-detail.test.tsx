/**
 * Toplu analiz: önce kısa özet, sonra seçilen IOC'nin rol bazlı detaylı raporu.
 *
 *  - Her sonuç satırında IOC'yi adıyla anan bir "Detay" düğmesi vardır.
 *  - Detay paneli seçilen sonucu ReportView ile gösterir; kapatılabilir.
 *  - "Raporu kaydet" kalıcı rapor oluşturur ve rapor sayfasına bağlantı verir.
 *  - Admin teknik rapora ek olarak yönetim panelini görür; diğer roller görmez.
 *  - Sunucu "everyday" gönderdiyse arayüz teknik görünüm açmaz.
 */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";

import { BatchDetailPanel } from "@/components/batch/BatchDetailPanel";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { effectiveAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import type { EnrichmentDTO } from "@/types/api";

const api = vi.hoisted(() => ({ enrichBatch: vi.fn(), enrichSingle: vi.fn() }));
const keyStatus = vi.hoisted(() => ({
  current: { state: { kind: "not-applicable" }, canAnalyze: true, reload: () => {} } as {
    state: { kind: string; verified?: unknown[]; unverified?: number };
    canAnalyze: boolean;
    reload: () => void;
  },
}));
vi.mock("@/hooks/useProviderKeyStatus", () => ({
  useProviderKeyStatus: () => keyStatus.current,
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  enrichBatch: api.enrichBatch,
  enrichSingle: api.enrichSingle,
}));

function makeResult(ioc: string, overrides: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score: 72, level: "HIGH", reasons: [] },
    providers: [
      { name: "AbuseIPDB", status: "success", data_summary: {}, response_time_ms: 321 },
    ],
    mitre: [],
    meta: {},
    ...overrides,
  };
}

const ADMIN_META = {
  audience: "admin",
  admin: {
    provider_timings_ms: { AbuseIPDB: 321 },
    provider_status_counts: { success: 1 },
    execution_time_ms: 1234.5,
    from_cache: false,
    cached_at: "2026-11-02T10:00:00",
    request_id: "req-123",
    providers_with_own_key: ["abuseipdb"],
  },
};

describe("BatchResultsTable — detay seçimi", () => {
  it("her sonuç satırında IOC'yi adıyla anan bir Detay düğmesi gösterir", async () => {
    const onSelect = vi.fn();
    const results = [makeResult("8.8.8.8"), makeResult("1.1.1.1")];
    render(
      <MemoryRouter>
        <BatchResultsTable results={results} errors={[]} onSelect={onSelect} />
      </MemoryRouter>,
    );
    const button = screen.getByRole("button", { name: /1\.1\.1\.1.*detay|detay.*1\.1\.1\.1/i });
    await userEvent.click(button);
    expect(onSelect).toHaveBeenCalledWith(results[1]);
  });

  it("seçili satırı işaretler", () => {
    const results = [makeResult("8.8.8.8"), makeResult("1.1.1.1")];
    render(
      <MemoryRouter>
        <BatchResultsTable
          results={results}
          errors={[]}
          onSelect={() => {}}
          selectedIoc="1.1.1.1"
        />
      </MemoryRouter>,
    );
    const selected = screen.getByRole("button", { name: /1\.1\.1\.1/i });
    expect(selected).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: /8\.8\.8\.8/i })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
  });
});

describe("BatchDetailPanel", () => {
  function renderPanel(props: Partial<Parameters<typeof BatchDetailPanel>[0]> = {}) {
    const onClose = vi.fn();
    const onSave = vi.fn().mockResolvedValue("6f1c2b4e-1111-4222-8333-944455556666");
    render(
      <MemoryRouter>
        <BatchDetailPanel
          result={makeResult("8.8.8.8")}
          audience="everyday"
          isAdmin={false}
          onClose={onClose}
          onSave={onSave}
          {...props}
        />
      </MemoryRouter>,
    );
    return { onClose, onSave };
  }

  it("seçilen IOC'nin raporunu başlığıyla gösterir", () => {
    renderPanel();
    const region = screen.getByRole("region", { name: /8\.8\.8\.8/ });
    expect(within(region).getByRole("article", { name: /analiz raporu/i })).toBeInTheDocument();
  });

  it("kapatılabilir", async () => {
    const { onClose } = renderPanel();
    await userEvent.click(screen.getByRole("button", { name: /kapat/i }));
    expect(onClose).toHaveBeenCalled();
  });

  it("raporu kaydedince rapor sayfasına bağlantı verir", async () => {
    const { onSave } = renderPanel();
    await userEvent.click(screen.getByRole("button", { name: /raporu kaydet/i }));
    expect(onSave).toHaveBeenCalledWith("8.8.8.8");
    const link = await screen.findByRole("link", { name: /kaydedilen raporu aç/i });
    expect(link).toHaveAttribute("href", "/reports/6f1c2b4e-1111-4222-8333-944455556666");
  });

  it("kaydetme başarısız olursa hatayı gösterir ve tekrar denemeye izin verir", async () => {
    const onSave = vi.fn().mockRejectedValue(new Error("Kota aşıldı"));
    renderPanel({ onSave });
    await userEvent.click(screen.getByRole("button", { name: /raporu kaydet/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Kota aşıldı");
    expect(screen.getByRole("button", { name: /raporu kaydet/i })).toBeEnabled();
  });

  it("zaten kayıtlı sonuç için kaydet yerine bağlantı gösterir", () => {
    renderPanel({
      result: makeResult("8.8.8.8", { report_id: "6f1c2b4e-1111-4222-8333-944455556666" }),
    });
    expect(screen.queryByRole("button", { name: /raporu kaydet/i })).toBeNull();
    expect(screen.getByRole("link", { name: /kaydedilen raporu aç/i })).toBeInTheDocument();
  });
});

describe("yönetim paneli", () => {
  it("admin teknik rapora ek olarak yönetim bilgisini görür", () => {
    render(
      <MemoryRouter>
        <ReportView result={makeResult("8.8.8.8", { meta: ADMIN_META })} audience="analyst" isAdmin />
      </MemoryRouter>,
    );
    const panel = screen.getByRole("region", { name: /yönetim bilgisi/i });
    expect(within(panel).getByText(/req-123/)).toBeInTheDocument();
    expect(within(panel).getByText("abuseipdb")).toBeInTheDocument();
    expect(within(panel).getByText(/1234/)).toBeInTheDocument();
  });

  it("SOC analisti yönetim panelini görmez", () => {
    render(
      <MemoryRouter>
        <ReportView result={makeResult("8.8.8.8", { meta: ADMIN_META })} audience="analyst" />
      </MemoryRouter>,
    );
    expect(screen.queryByRole("region", { name: /yönetim bilgisi/i })).toBeNull();
  });

  it("sunucu yönetim bloğu göndermediyse panel açılmaz", () => {
    render(
      <MemoryRouter>
        <ReportView result={makeResult("8.8.8.8")} audience="analyst" isAdmin />
      </MemoryRouter>,
    );
    expect(screen.queryByRole("region", { name: /yönetim bilgisi/i })).toBeNull();
  });
});

describe("effectiveAudience", () => {
  it.each([
    ["analyst", { audience: "everyday" }, "everyday"],
    ["analyst", { audience: "analyst" }, "analyst"],
    ["analyst", { audience: "admin" }, "analyst"],
    ["analyst", {}, "analyst"],
    ["everyday", { audience: "analyst" }, "everyday"],
    ["analyst", { audience: "bogus" }, "everyday"],
  ] as const)("oturum %s + meta %j → %s", (session, meta, expected) => {
    expect(effectiveAudience(session, meta)).toBe(expected);
  });
});


describe("BatchAnalyzePage — özet, seçim ve detay", () => {
  function auth(role: string): AuthContextValue {
    return {
      status: "authenticated",
      user: { username: "u", role },
      login: async () => undefined,
      logout: async () => undefined,
      getAccessToken: () => null,
    };
  }

  beforeEach(() => {
    api.enrichBatch.mockReset();
    api.enrichSingle.mockReset();
    keyStatus.current = { state: { kind: "not-applicable" }, canAnalyze: true, reload: () => {} };
  });

  it("doğrulanmış key yoksa kapı mesajını gösterir ve toplu analizi başlatmaz", async () => {
    keyStatus.current = { state: { kind: "missing", unverified: 0 }, canAnalyze: false, reload: () => {} };
    render(
      <AuthContext.Provider value={auth("user")}>
        <MemoryRouter>
          <BatchAnalyzePage />
        </MemoryRouter>
      </AuthContext.Provider>,
    );
    expect(screen.getByTestId("provider-key-gate")).toBeInTheDocument();
    await userEvent.type(screen.getByRole("textbox"), "8.8.8.8");
    expect(screen.getByTestId("batch-submit")).toBeDisabled();
    expect(api.enrichBatch).not.toHaveBeenCalled();
  });

  async function runBatch(role: string, results: EnrichmentDTO[]) {
    api.enrichBatch.mockResolvedValue({
      results,
      errors: [],
      summary: { total: results.length, unique: results.length, success: results.length, failed: 0 },
    });
    render(
      <AuthContext.Provider value={auth(role)}>
        <MemoryRouter>
          <BatchAnalyzePage />
        </MemoryRouter>
      </AuthContext.Provider>,
    );
    await userEvent.type(screen.getByRole("textbox"), results.map((r) => r.ioc).join("{Enter}"));
    await userEvent.click(screen.getByTestId("batch-submit"));
    await screen.findByText("Toplu Sonuçlar");
  }

  it("önce yalnızca özeti gösterir; detay seçilince açılır ve kapanır", async () => {
    await runBatch("user", [makeResult("8.8.8.8", { meta: { audience: "everyday" } }), makeResult("1.1.1.1", { meta: { audience: "everyday" } })]);
    expect(screen.queryByTestId("batch-detail-panel")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: /1\.1\.1\.1 için detaylı/i }));
    const panel = screen.getByRole("region", { name: /1\.1\.1\.1 detaylı raporu/ });
    expect(within(panel).getByTestId("everyday-report")).toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("button", { name: /kapat/i }));
    expect(screen.queryByTestId("batch-detail-panel")).toBeNull();
  });

  it("admin teknik raporu ve yönetim panelini görür", async () => {
    await runBatch("admin", [makeResult("8.8.8.8", { meta: ADMIN_META })]);
    await userEvent.click(screen.getByRole("button", { name: /8\.8\.8\.8 için detaylı/i }));
    const panel = screen.getByTestId("batch-detail-panel");
    expect(within(panel).getByTestId("analyst-report")).toBeInTheDocument();
    expect(within(panel).getByRole("region", { name: /yönetim bilgisi/i })).toBeInTheDocument();
  });

  it("raporu kaydet seçilen IOC için JSON raporu cache üzerinden oluşturur", async () => {
    await runBatch("analyst", [makeResult("8.8.8.8", { meta: { audience: "analyst" } })]);
    api.enrichSingle.mockResolvedValue(
      makeResult("8.8.8.8", { report_id: "6f1c2b4e-1111-4222-8333-944455556666" }),
    );
    await userEvent.click(screen.getByRole("button", { name: /8\.8\.8\.8 için detaylı/i }));
    await userEvent.click(screen.getByRole("button", { name: /raporu kaydet/i }));
    expect(api.enrichSingle).toHaveBeenCalledWith({
      ioc: "8.8.8.8",
      save_report_format: "json",
      use_cache: true,
    });
    expect(await screen.findByRole("link", { name: /kaydedilen raporu aç/i })).toHaveAttribute(
      "href",
      "/reports/6f1c2b4e-1111-4222-8333-944455556666",
    );
  });
});

describe("BatchForm — provider key kapısı", () => {
  it("analiz engelliyken gönderilmez ve düğme nedeni açıklayan mesaja bağlanır", async () => {
    const { BatchForm } = await import("@/components/batch/BatchForm");
    const onSubmit = vi.fn();
    render(
      <BatchForm onSubmit={onSubmit} submitting={false} blocked blockedReasonId="provider-key-gate" />,
    );
    await userEvent.type(screen.getByRole("textbox"), "8.8.8.8");
    const submit = screen.getByTestId("batch-submit");
    expect(submit).toBeDisabled();
    expect(submit).toHaveAttribute("aria-describedby", "provider-key-gate");
    // Enter ile gönderim de engellenir.
    await userEvent.type(screen.getByRole("textbox"), "{Enter}");
    submit.closest("form")?.requestSubmit();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("engel yokken normal gönderilir", async () => {
    const { BatchForm } = await import("@/components/batch/BatchForm");
    const onSubmit = vi.fn();
    render(<BatchForm onSubmit={onSubmit} submitting={false} />);
    await userEvent.type(screen.getByRole("textbox"), "8.8.8.8");
    await userEvent.click(screen.getByTestId("batch-submit"));
    expect(onSubmit).toHaveBeenCalled();
    expect(screen.getByTestId("batch-submit")).not.toHaveAttribute("aria-describedby");
  });
});
