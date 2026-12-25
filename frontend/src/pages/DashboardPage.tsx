import { useAuth } from "@/auth/useAuth";
import { Icon } from "@/components/common/Icon";
import { useCommandPalette } from "@/components/command/CommandPalette";
import { RoleSections } from "@/components/dashboard/RoleSections";
import { resolveReportAudience } from "@/components/report/reportAudience";

/**
 * Search-first dashboard (design D, revised). The hero speaks to the role:
 * plain words for everyday users, the usual terms for SOC members. Backend
 * status stays in the top bar and navigation in the sidebar; below the hero
 * each role gets its own summary (RoleSections).
 */
const HERO = {
  everyday: {
    title: "Şüphelendiğin şeyi kontrol et",
    lead: "Bir IP, site adresi, bağlantı, dosya özeti (hash) ya da e-posta yapıştır; bağladığın kaynaklarla saniyeler içinde bir sonuç al.",
    placeholder: "örn. sahte-banka-giris.com · 185.220.101.1 · user@host",
  },
  analyst: {
    title: "Bir göstergeyi araştırın",
    lead: "IP, domain, URL, hash veya e-posta girin; doğrulanmış provider key'lerinizle zenginleştirip saniyeler içinde karar verin.",
    placeholder: "8.8.8.8 · evil.example.com · https://… · hash · user@host",
  },
} as const;

export function DashboardPage() {
  const palette = useCommandPalette();
  const { user } = useAuth();
  const hero = HERO[resolveReportAudience(user?.role)];

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <section className="pt-4 text-center sm:pt-8">
        <h1 className="text-3xl font-semibold tracking-tight text-slate-50 sm:text-4xl">{hero.title}</h1>
        <p className="mx-auto mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{hero.lead}</p>
        <button
          type="button"
          onClick={palette.open}
          aria-label="IOC ara (Ctrl K)"
          className="gradient-border mx-auto mt-6 flex w-full max-w-2xl items-center gap-3 rounded-2xl bg-[linear-gradient(180deg,rgb(50_50_100/0.42),rgb(24_24_50/0.3))] px-5 py-4 text-left shadow-[0_0_0_6px_rgb(99_102_241/0.08),0_14px_40px_rgb(0_0_0/0.35)] transition hover:shadow-[0_0_0_6px_rgb(99_102_241/0.16),0_14px_40px_rgb(0_0_0/0.35)]"
        >
          <Icon name="search" className="h-5 w-5 shrink-0 text-indigo-300" />
          <span className="min-w-0 flex-1 truncate text-[15px] text-slate-400">{hero.placeholder}</span>
          <span className="kbd hidden sm:inline-flex">Ctrl K</span>
        </button>
      </section>

      <RoleSections />
    </div>
  );
}
