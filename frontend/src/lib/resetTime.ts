/** When a quota renews, in the device's own time: "bugün 03:00", "yarın 03:00", "1 Ocak 03:00". */
export function resetText(iso: string | null | undefined, now: number = Date.now()): string | null {
  if (!iso) return null;
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return null;
  const time = at.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
  const today = new Date(now);
  const sameDay = (d: Date) => d.toDateString() === at.toDateString();
  if (sameDay(today)) return `bugün ${time}`;
  if (sameDay(new Date(today.getFullYear(), today.getMonth(), today.getDate() + 1))) return `yarın ${time}`;
  return `${at.toLocaleDateString("tr-TR", { day: "numeric", month: "long" })} ${time}`;
}
