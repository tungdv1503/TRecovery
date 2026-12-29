import type { RecoveryHealth } from "../types/ipc";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatTimestamp(unixSecs: number | null): string {
  if (!unixSecs) return "—";
  try {
    const d = new Date(unixSecs * 1000);
    return d.toLocaleDateString(undefined, {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    });
  } catch {
    return "—";
  }
}

export function healthBadgeClass(health: RecoveryHealth): string {
  switch (health) {
    case "Good":
      return "border-emerald-500/30 bg-emerald-500/15 text-emerald-300";
    case "Partial":
      return "border-amber-500/30 bg-amber-500/15 text-amber-300";
    case "TrimmedSuspected":
      return "border-orange-500/30 bg-orange-500/15 text-orange-300";
    case "Overwritten":
      return "border-rose-500/30 bg-rose-500/15 text-rose-300";
    case "Unsupported":
      return "border-slate-600/50 bg-slate-700/40 text-slate-300";
  }
}
