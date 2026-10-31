import { Card } from "@/components/common/Card";
import { formatBytes, formatNumber } from "@/lib/format";
import type { CacheStatsDTO } from "@/types/api";

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-surface-border bg-surface p-3">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-1 font-mono text-xl text-slate-100">{value}</p>
    </div>
  );
}

export function CacheStatsCard({ stats }: { stats: CacheStatsDTO }) {
  return (
    <Card title="Cache İstatistikleri">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Stat label="Kayıtlar" value={formatNumber(stats.entries)} />
        <Stat label="Hit" value={formatNumber(stats.hits)} />
        <Stat label="Miss" value={formatNumber(stats.misses)} />
        <Stat label="Boyut" value={formatBytes(stats.size_bytes)} />
        <Stat
          label="TTL (saat)"
          value={stats.ttl_hours != null ? String(stats.ttl_hours) : "—"}
        />
      </div>
      <p className="mt-3 text-xs text-slate-500">
        Cache temizleme işlemi admin operasyonudur ve bilinçli olarak bu UI'da
        gösterilmemektedir.
      </p>
    </Card>
  );
}