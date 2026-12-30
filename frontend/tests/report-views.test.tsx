/**
 * Rol bazlı rapor görünümü.
 *
 *  - Görünüm oturum rolünden seçilir; `analyst` ve `admin` analist (teknik)
 *    görünümünü alır (admin ayrıca yönetim panelini görür). Bilinmeyen ve eksik
 *    rol en az ayrıcalıklı (günlük) görünümü alır.
 *  - Günlük görünüm analist içeriğini DOM'a hiç koymaz.
 *  - Risk score ile detection confidence ayrı açıklanır; başarısız sağlayıcı temiz
 *    gösterilmez; grafikler yalnızca gerçek metriklerden çizilir.
 *  - AI yalnızca `source: "ai"` olduğunda AI olarak etiketlenir.
 */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import type { ReactNode } from "react";
import { describe, expect, it } from "vitest";

import type { AuthContextValue } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { AuthContext } from "@/auth/useAuth";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { MitreMatrix } from "@/components/mitre/MitreMatrix";
import { resolveReportAudience } from "@/components/report/reportAudience";
import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import { useReportAudience, useReportSession } from "@/components/report/useReportAudience";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

const AI: AIAnalysisDTO = {
  summary: "Bu IP adresi Tor çıkış noktası olarak biliniyor.",
  key_findings: ["AbuseIPDB yüksek güven bildiriyor"],
  recommendations: [],
  analyst_note: "SOC: Tor exit; firewall loglarında bağlantıları arayın.",
  detection_confidence: 0.65,
  ai_confidence: 0.7,
  requires_human_review: false,
  why_malicious: [],
  why_benign: [],
  weak_signals: [],
  prioritized_recommendations: [{ action: "Perimeter'da engelle", priority: "high", rationale: "r" }],
  tags: [],
  confidence: 0.7,
  audit_trail: { model: "test-model" },
  source: "ai",
};

function dto(overrides: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc: "185.220.101.1",
    ioc_type: "ipv4",
    risk: {
      score: 44,
      level: "MEDIUM",
      reasons: ["AbuseIPDB: 100% abuse confidence, 409 reports."],
      detection_confidence: 0.65,
      breakdown: { virustotal: 4, abuseipdb: 25, otx: 15, shodan: 0 },
      evidence_strength: "strong",
      evidence_status: "partial",
      provider_coverage: { queried: 5, responded: 4, failed: 1, not_found: 0 },
      unavailable_providers: ["Shodan"],
      applied_floors: ["otx_pulses_high"],
    },
    providers: [
      {
        name: "VirusTotal",
        status: "success",
        data_summary: {
          total_engines: 92,
          malicious_count: 13,
          suspicious_count: 4,
          last_analysis_date: 1_760_000_000,
        },
      },
      {
        name: "AbuseIPDB",
        status: "success",
        data_summary: { abuse_confidence_score: 100, total_reports: 409 },
      },
      { name: "AlienVault OTX", status: "success", data_summary: { pulse_count: 50 } },
      {
        name: "GreyNoise",
        status: "success",
        data_summary: { classification: "unknown", noise: false, riot: false },
      },
      { name: "Shodan", status: "error", data_summary: {}, error: "HTTP 403" },
      { name: "ZeroBounce", status: "unsupported", data_summary: {} },
    ],
    mitre: [
      {
        tactic: "Command and Control",
        technique_id: "T1090",
        technique_name: "Proxy",
        description: "Tor exit node infrastructure context.",
        basis: "contextual",
        evidence: "AbuseIPDB: Tor exit node.",
      },
      { tactic: "Credential Access", technique_id: "T1110", technique_name: "Brute Force" },
    ],
    ai_analysis: AI,
    meta: { timestamp: "2026-10-30T10:00:00+00:00", from_cache: true, request_id: "req-1" },
    ...overrides,
  };
}

function renderView(result: EnrichmentDTO, audience: ReportAudience) {
  return render(
    <MemoryRouter>
      <ReportView result={result} audience={audience} />
    </MemoryRouter>,
  );
}

function AuthAs({ value, children }: { value: AuthContextValue | null; children: ReactNode }) {
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function authValue(status: AuthContextValue["status"], role: string | null): AuthContextValue {
  return {
    status,
    user: role === null ? null : { username: "u", role },
    login: async () => undefined,
    logout: async () => undefined,
    getAccessToken: () => null,
  };
}

function AudienceProbe() {
  return <span data-testid="audience">{useReportAudience()}</span>;
}

function SessionProbe() {
  const { audience, accountRoleLabel } = useReportSession();
  return <span data-testid="session">{`${audience}|${accountRoleLabel ?? "null"}`}</span>;
}

describe("rapor görünümü — rol çözümleme", () => {
  it.each([
    ["analyst", "analyst"],
    ["admin", "analyst"],
    ["Analyst", "everyday"],
    ["Admin", "everyday"],
    ["viewer", "everyday"],
    ["", "everyday"],
    ["__proto__", "everyday"],
    ["constructor", "everyday"],
    [undefined, "everyday"],
    [null, "everyday"],
    [{ role: "analyst" }, "everyday"],
  ])("rol %j → %s", (role, expected) => {
    expect(resolveReportAudience(role)).toBe(expected);
  });

  it.each([
    [authValue("authenticated", "analyst"), "analyst"],
    [authValue("authenticated", "admin"), "analyst"],
    [authValue("authenticated", "superuser"), "everyday"],
    [authValue("anonymous", null), "everyday"],
    [authValue("unknown", "analyst"), "everyday"],
    [null, "everyday"],
  ])("oturum durumundan görünüm seçer (%#)", (value, expected) => {
    render(
      <AuthAs value={value}>
        <AudienceProbe />
      </AuthAs>,
    );
    expect(screen.getByTestId("audience")).toHaveTextContent(expected);
  });
});

describe("hesap rolü etiketi", () => {
  it.each([
    ["admin", "Yönetici"],
    ["analyst", "SOC Ekip Üyesi"],
    ["Admin", "Rol bilinmiyor"],
    ["viewer", "Rol bilinmiyor"],
    ["__proto__", "Rol bilinmiyor"],
    [undefined, "Rol bilinmiyor"],
    [null, "Rol bilinmiyor"],
  ])("%j → %s", (role, label) => {
    expect(roleLabel(role)).toBe(label);
  });

  it.each([
    [authValue("authenticated", "admin"), "analyst|Yönetici"],
    [authValue("authenticated", "analyst"), "analyst|SOC Ekip Üyesi"],
    [authValue("authenticated", "auditor"), "everyday|Rol bilinmiyor"],
    [authValue("anonymous", null), "everyday|null"],
  ])("oturumdan görünüm ve rol etiketi (%#)", (value, expected) => {
    render(
      <AuthAs value={value}>
        <SessionProbe />
      </AuthAs>,
    );
    expect(screen.getByTestId("session")).toHaveTextContent(expected);
  });

  it("rapor üstünde hangi rolle hangi raporun gösterildiğini söyler; görünüm değiştirme kontrolü yoktur", () => {
    render(
      <MemoryRouter>
        <ReportView result={dto()} audience="everyday" accountRoleLabel="Yönetici" />
      </MemoryRouter>,
    );
    const notice = screen.getByTestId("report-audience-notice");
    expect(notice).toHaveTextContent("Sade rapor");
    expect(notice).toHaveTextContent("Hesap rolü: Yönetici");
    // Kaldırıldı (UI iyileştirmeleri 2026-12-25): kullanıcıya göremediği raporu hatırlatmıyoruz.
    expect(notice).not.toHaveTextContent(/yalnızca SOC Ekip Üyesi ve Yönetici rolündeki hesaplara/);
    expect(within(notice).queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByRole("radio")).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /SOC|analist|görünüm/i })).not.toBeInTheDocument();
  });

  it("rol bilgisi yoksa bunu açıkça söyler", () => {
    render(
      <MemoryRouter>
        <ReportView result={dto()} audience="everyday" accountRoleLabel={null} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId("report-audience-notice")).toHaveTextContent(
      "Oturumda hesap rolü yok",
    );
  });
});

describe("günlük kullanıcı raporu", () => {
  it("analist içeriğini DOM'a hiç koymaz", async () => {
    const { container } = renderView(dto(), "everyday");
    expect(screen.getByTestId("everyday-report")).toBeInTheDocument();
    expect(screen.queryByTestId("analyst-report")).not.toBeInTheDocument();

    // Tüm sağlayıcı ayrıntılarını aç: açıkken bile ham alan yok.
    for (const button of screen.getAllByRole("button", { name: /Detayları göster/ })) {
      await userEvent.click(button);
    }
    const text = container.textContent ?? "";
    for (const forbidden of [
      // MITRE ATT&CK technique ID ve adları artık her role gösterilir
      // (teknik terimler İngilizce kalır); ham provider alanları gösterilmez.
      "malicious_count",
      "abuse_confidence_score",
      "pulse_count",
      "409 reports",
      "otx_pulses_high",
      "SOC: Tor exit",
      // AI öncelikli önerileri artık AI analizinin parçası olarak her role
      // gösterilir; analist notu ve AI çağrı metadata'sı göstermez.
      "test-model",
      "request_id",
      "HTTP 403",
    ]) {
      expect(text, forbidden).not.toContain(forbidden);
    }
  });

  it("sonucu sade dille, dayandığı veri ve atılabilecek adımla özetler", () => {
    renderView(dto(), "everyday");
    expect(screen.getByText(/İncelenen IOC · IPv4/)).toBeInTheDocument();
    expect(screen.getByTestId("everyday-headline")).toHaveTextContent(/suspicious işaretler/);
    expect(screen.getByText(/5 provider sorgulandı, 4 tanesi/)).toBeInTheDocument();
    expect(screen.getByText(/Ne yapabilirsiniz\?/)).toBeInTheDocument();
    expect(screen.getByText("Risk level: MEDIUM")).toBeInTheDocument();
  });

  it("yetersiz veriyi 'güvenli' olarak sunmaz", () => {
    renderView(
      dto({
        risk: { score: 0, level: "LOW", reasons: [], evidence_status: "insufficient_data" },
        providers: [{ name: "Shodan", status: "timeout", data_summary: {} }],
        mitre: [],
        ai_analysis: null,
      }),
      "everyday",
    );
    expect(screen.getByTestId("everyday-headline")).toHaveTextContent(/sonuç bilinmiyor/);
    expect(screen.getByText(/güvenli olduğu anlamına gelmez/)).toBeInTheDocument();
    expect(screen.getByTestId("low-score-note")).toBeInTheDocument();
  });

  it("source=ai ise AI analizini AI etiketiyle gösterir; SOC önerilerini, analist notunu ve model metadata'sını göstermez", () => {
    renderView(dto(), "everyday");
    expect(screen.getByTestId("everyday-ai-badge")).toHaveTextContent(/Yapay zekâ tarafından yazıldı/);
    expect(screen.getByRole("heading", { name: "Yapay zekâ yorumu" })).toBeInTheDocument();
    expect(screen.getByText(AI.summary)).toBeInTheDocument();
    expect(screen.getByText("AbuseIPDB yüksek güven bildiriyor")).toBeInTheDocument();
    expect(screen.queryByText("Perimeter'da engelle")).not.toBeInTheDocument();
    expect(screen.queryByText(/firewall loglarında/)).not.toBeInTheDocument();
    expect(screen.queryByTestId("audit-trail-toggle")).not.toBeInTheDocument();
  });

  it.each([
    ["deterministik özet", { ...AI, source: "deterministic" as const }],
    ["kaynağı bildirilmemiş anlatı", { ...AI, source: null }],
    ["AI yanıtı yok", null],
  ])("%s için AI kullanılmış gibi davranmaz", (_name, analysis) => {
    const { container } = renderView(dto({ ai_analysis: analysis }), "everyday");
    expect(screen.queryByTestId("everyday-ai-badge")).not.toBeInTheDocument();
    expect(screen.getByTestId("everyday-ai-unavailable")).toBeInTheDocument();
    expect(container.textContent).not.toContain(AI.summary);
    // Deterministik bölüm yine eksiksiz.
    expect(screen.getByTestId("score-confidence-panel")).toBeInTheDocument();
  });

  it("MITRE ATT&CK'i İngilizce tactic/technique terimleri ve Türkçe açıklamayla anlatır", () => {
    renderView(dto(), "everyday");
    expect(screen.getByRole("heading", { name: "MITRE ATT&CK" })).toBeInTheDocument();
    expect(screen.queryByText(/saldırı davranış/i)).not.toBeInTheDocument();
    const list = screen.getByTestId("everyday-mitre-list");
    // Tactic ve technique adları İngilizce, ID'leriyle.
    expect(within(list).getByText("Command and Control")).toBeInTheDocument();
    expect(within(list).getByText("Credential Access")).toBeInTheDocument();
    expect(within(list).getByText("T1090")).toBeInTheDocument();
    expect(within(list).getByText("Proxy")).toBeInTheDocument();
    expect(within(list).getByText("T1110")).toBeInTheDocument();
    // Anlatım Türkçe: tactic'in ne anlama geldiği ve eşleşmenin basis'i.
    expect(within(list).getByText(/uzaktan iletişim/)).toBeInTheDocument();
    expect(within(list).getByText("Contextual")).toBeInTheDocument();
    expect(within(list).getByText(/gerçekleştiği kanıtlanmadı/)).toBeInTheDocument();
    // basis gelmeyen eşleşme Observed gibi sunulmaz.
    expect(within(list).getByText(/basis bildirilmedi/i)).toBeInTheDocument();
    expect(within(list).queryByText("Observed")).not.toBeInTheDocument();
  });
});

describe("dil kuralı: anlatım Türkçe, teknik terimler İngilizce (tüm roller)", () => {
  async function openAll() {
    for (const button of screen.queryAllByRole("button", { name: /Detayları göster/ })) {
      await userEvent.click(button);
    }
  }

  it.each(["everyday", "analyst"] as const)("%s görünümü teknik terimleri İngilizce yazar", async (audience) => {
    const { container } = renderView(dto(), audience);
    await openAll();
    const text = container.textContent ?? "";
    for (const term of ["Risk score", "Detection confidence", "MEDIUM", "provider", "MITRE ATT&CK"]) {
      expect(text, term).toContain(term);
    }
    for (const translated of [
      "Risk puanı",
      "Kanıtın gücü",
      "Tespit güveni",
      "Kaynak sonuçları",
      "Kötüye kullanım puanı",
      "güvenlik taramasından",
      "Motor kararları",
      "Olası saldırı",
      "Orta",
    ]) {
      expect(text, translated).not.toContain(translated);
    }
  });

  it("sade rapor provider bulgularını İngilizce terimlerle Türkçe anlatır", async () => {
    const { container } = renderView(dto(), "everyday");
    await openAll();
    const text = container.textContent ?? "";
    expect(text).toContain("engine");
    expect(text).toContain("detection ratio");
    expect(text).toContain("abuse confidence score");
    expect(text).toContain("pulse");
    expect(text).toContain("IPv4");
  });
});

describe("analist raporu", () => {
  it("SOC özeti, deterministik bölüm, MITRE ID'leri ve AI katmanını gösterir", () => {
    renderView(dto(), "analyst");
    const summary = screen.getByTestId("soc-summary");
    expect(summary).toHaveTextContent("Risk score44/100");
    expect(summary).toHaveTextContent("Kapsamkısmi (4/5)");
    expect(screen.getByRole("region", { name: "Triaj özeti" })).toHaveTextContent("Yapay zekâ yorumu: eklendi");
    expect(screen.getByText("AbuseIPDB: 100% abuse confidence, 409 reports.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "T1090" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Yapay zekâ yorumu" })).toBeInTheDocument();
    expect(screen.getByText(/firewall loglarında/)).toBeInTheDocument();
  });

  it("deterministik anlatıyı AI olarak etiketlemez ve yorum eklenmediğini söyler", () => {
    renderView(dto({ ai_analysis: { ...AI, source: "deterministic", ai_confidence: 0 } }), "analyst");
    expect(screen.queryByRole("heading", { name: "Yapay zekâ yorumu" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Kural tabanlı özet" })).toBeInTheDocument();
    expect(screen.getByTestId("analyst-ai-unavailable")).toHaveTextContent(/eklenmedi/);
  });

  it("basis gelmeyen MITRE eşleşmesini 'Basis bildirilmedi' olarak işaretler", () => {
    render(<MitreMatrix techniques={dto().mitre} />);
    const unknown = screen
      .getAllByTestId("mitre-basis-badge")
      .find((b) => b.getAttribute("data-basis") === "unknown");
    expect(unknown).toHaveTextContent("Basis bildirilmedi");
  });
});

describe("risk score ve detection confidence", () => {
  it.each(["everyday", "analyst"] as const)(
    "%s görünümünde iki ayrı panel ve ayrı açıklama vardır",
    (audience) => {
      renderView(dto(), audience);
      const panel = screen.getByTestId("score-confidence-panel");
      const sections = within(panel).getAllByRole("region");
      expect(sections).toHaveLength(2);
      expect(sections[0]).toHaveTextContent("44");
      expect(sections[1]).toHaveTextContent("65%");
      expect(sections[1]).toHaveTextContent(/Risk score'dan ayrı/);
    },
  );

  it("güven alanı yoksa uydurmaz", () => {
    renderView(
      dto({ risk: { score: 10, level: "LOW", reasons: [], detection_confidence: null } }),
      "analyst",
    );
    expect(screen.getByText("Bu sonuçta detection confidence bildirilmedi.")).toBeInTheDocument();
    expect(screen.getByText("Provider coverage bu sonuçta bildirilmedi.")).toBeInTheDocument();
  });

  it("verinin zamanını ve önbellekten geldiğini gösterir", () => {
    renderView(dto(), "analyst");
    expect(screen.getByTestId("data-freshness")).toHaveTextContent(/from_cache/);
  });
});

describe("sağlayıcı sonuçları", () => {
  it("erişilemeyen provider'ın açıklaması ayrıntı açılınca tekrarlanmaz", async () => {
    render(<ProviderResults providers={dto().providers} audience="everyday" />);
    const shodan = screen
      .getAllByTestId("provider-card")
      .find((c) => c.getAttribute("data-provider-status") === "error")!;
    await userEvent.click(within(shodan).getByRole("button", { name: /Detayları göster/ }));
    expect(within(shodan).getAllByText(/temiz ya da zararlı olduğu anlamına gelmez/)).toHaveLength(1);
  });

  it("başarısız sağlayıcıyı doğru adlandırır ve diğerlerinin başarısını korur", () => {
    render(<ProviderResults providers={dto().providers} audience="everyday" />);
    const cards = screen.getAllByTestId("provider-card");
    const shodan = cards.find((c) => c.getAttribute("data-provider-status") === "error")!;
    expect(within(shodan).getByText("Auth hatası (HTTP 401/403)")).toBeInTheDocument();
    expect(within(shodan).getByText("Değerlendirmeye katılmadı")).toBeInTheDocument();
    expect(within(shodan).getByText(/temiz ya da zararlı olduğu anlamına gelmez/)).toBeInTheDocument();
    const strip = screen.getByTestId("provider-coverage-strip");
    expect(strip).toHaveTextContent("4 yanıt verdi");
    expect(strip).toHaveTextContent("1 erişilemedi");
    expect(strip).toHaveTextContent(/yanıt veren provider'ların bulguları geçerliliğini korur/);
  });

  it("rate_limited durumunu kota olarak adlandırır", () => {
    render(<ProviderResults providers={[{ name: "VirusTotal", status: "rate_limited", data_summary: {} }]} />);
    expect(screen.getByText("Rate limit (HTTP 429)")).toBeInTheDocument();
  });

  it("analist ayrıntısında ham alan adı, anlamı, zaman ve skor katkısı vardır", async () => {
    render(
      <ProviderResults
        providers={dto().providers.slice(0, 1)}
        audience="analyst"
        breakdown={{ virustotal: 4 }}
      />,
    );
    expect(screen.getByText(/skora katkı 4 puan/)).toBeInTheDocument();
    expect(screen.getByText("malicious 13/92 · suspicious 4")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: /Detayları göster/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("malicious_count", { selector: "dt" })).toBeInTheDocument();
    expect(screen.getByText(/Malicious engine sayısı/)).toBeInTheDocument();
    expect(screen.getByText(/Last analysis · /)).toBeInTheDocument();
  });
});

describe("sağlayıcı grafikleri", () => {
  async function openAll() {
    for (const button of screen.getAllByRole("button", { name: /Detayları göster/ })) {
      await userEvent.click(button);
    }
  }

  it("yalnızca gerçek metrikleri olan sağlayıcılar için grafik çizer", async () => {
    render(<ProviderResults providers={dto().providers} audience="analyst" />);
    await openAll();
    const vt = screen.getByTestId("vt-engine-chart");
    expect(within(vt).getByRole("img")).toHaveAccessibleName(
      /toplam 92 engine\. Malicious: 13, Suspicious: 4, Ayrıntısı bildirilmeyen: 75/,
    );
    const meter = screen.getByRole("meter", { name: /AbuseIPDB/ });
    expect(meter).toHaveAttribute("aria-valuenow", "100");
    // OTX, GreyNoise, Shodan, ZeroBounce: ölçeği olan metrik yok → grafik yok.
    expect(screen.getAllByTestId("vt-engine-chart")).toHaveLength(1);
    expect(screen.getAllByTestId("abuse-confidence-meter")).toHaveLength(1);
  });

  it("eksik/null değerleri sıfır kabul edip grafik uydurmaz", async () => {
    render(
      <ProviderResults
        providers={[
          { name: "VirusTotal", status: "success", data_summary: { total_engines: 70, malicious_count: null } },
          { name: "AbuseIPDB", status: "success", data_summary: { abuse_confidence_score: null } },
        ]}
      />,
    );
    await openAll();
    expect(screen.queryByTestId("vt-engine-chart")).not.toBeInTheDocument();
    expect(screen.queryByTestId("abuse-confidence-meter")).not.toBeInTheDocument();
  });

  it("tutarsız sayımlardan grafik çizmez", async () => {
    render(
      <ProviderResults
        providers={[
          { name: "VirusTotal", status: "success", data_summary: { total_engines: 5, malicious_count: 9 } },
        ]}
      />,
    );
    await openAll();
    expect(screen.queryByTestId("vt-engine-chart")).not.toBeInTheDocument();
  });
});
