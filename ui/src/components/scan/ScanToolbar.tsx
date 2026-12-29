import { useEffect, useRef, useState } from "react";
import { Download, RotateCcw, Search, Square } from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes, formatVolumeMountLabel } from "../../lib/formatters";
import { useRecoveryStore } from "../../store/recovery-store";

interface ScanToolbarProps {
  onStopScan: () => void;
  onRescan: () => void;
}

export function ScanToolbar({ onStopScan, onRescan }: ScanToolbarProps) {
  const t = useT();
  const searchRef = useRef<HTMLInputElement>(null);

  const selectedVolume = useRecoveryStore((s) => s.selectedVolume);
  const scanMode = useRecoveryStore((s) => s.scanMode);
  const scanStatus = useRecoveryStore((s) => s.scanStatus);
  const scanProgress = useRecoveryStore((s) => s.scanProgress);
  const badSectorWarnings = useRecoveryStore((s) => s.badSectorWarnings);
  const totalMatched = useRecoveryStore((s) => s.totalMatched);
  const totalMatchedBytes = useRecoveryStore((s) => s.totalMatchedBytes);
  const selection = useRecoveryStore((s) => s.selection);
  const setFilter = useRecoveryStore((s) => s.setFilter);
  const setRecoveryModalOpen = useRecoveryStore((s) => s.setRecoveryModalOpen);

  const [searchInput, setSearchInput] = useState("");

  // Reset local input when a new scan begins
  useEffect(() => {
    if (scanStatus === "scanning") {
      setSearchInput("");
    }
  }, [scanStatus]);

  // Debounce search query by 200ms (skip no-op updates on mount)
  useEffect(() => {
    const id = window.setTimeout(() => {
      const current = useRecoveryStore.getState().filter.search_query ?? "";
      if (searchInput === current) return;
      setFilter({ search_query: searchInput });
    }, 200);
    return () => window.clearTimeout(id);
  }, [searchInput, setFilter]);

  // Ctrl+F keyboard shortcut focuses search input
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const summary = (() => {
    if (selection.mode === "explicit") {
      let bytes = 0;
      for (const sz of selection.explicitIds.values()) bytes += sz;
      return { count: selection.explicitIds.size, bytes };
    }
    let excludedBytes = 0;
    for (const sz of selection.excludedIds.values()) excludedBytes += sz;
    return {
      count: Math.max(0, totalMatched - selection.excludedIds.size),
      bytes: Math.max(0, totalMatchedBytes - excludedBytes),
    };
  })();
  const isScanning = scanStatus === "scanning";
  const pct = scanProgress ? Math.round(scanProgress.progress_pct) : 0;

  return (
    <div className="flex shrink-0 flex-col gap-2.5 border-b border-slate-800 bg-slate-900/60 px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <span className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-200">
            {formatVolumeMountLabel(selectedVolume)} · {selectedVolume?.filesystem} ·{" "}
            {t(`scan.mode.${scanMode}`)}
          </span>

          <div className="text-xs text-slate-300 tabular-nums">
            {isScanning ? (
              <span>
                {t("scan.scanning")} {pct}% ({scanProgress?.files_found.toLocaleString() ?? 0} ·{" "}
                {(scanProgress?.mb_per_sec ?? 0).toFixed(1)} MB/s)
              </span>
            ) : scanStatus === "cancelled" ? (
              <span className="text-amber-300">{t("scan.cancelled")}</span>
            ) : (
              <span>
                {t("scan.foundSummary", {
                  matched: totalMatched.toLocaleString(),
                  size: formatBytes(totalMatchedBytes),
                })}
              </span>
            )}
          </div>

          {badSectorWarnings > 0 && (
            <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-300 tabular-nums">
              {t("scan.badSectors", { count: badSectorWarnings })}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              ref={searchRef}
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder={t("scan.searchPlaceholder")}
              className="w-64 rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-emerald-500/70 focus:outline-none"
            />
          </div>

          {isScanning ? (
            <button
              type="button"
              onClick={onStopScan}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25"
            >
              <Square className="h-3.5 w-3.5 fill-current" />
              {t("scan.stop")}
            </button>
          ) : (
            <button
              type="button"
              onClick={onRescan}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {t("scan.rescan")}
            </button>
          )}

          <button
            type="button"
            disabled={isScanning || summary.count === 0}
            onClick={() => setRecoveryModalOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500 tabular-nums"
          >
            <Download className="h-3.5 w-3.5" />
            {t("scan.recoverCta", {
              count: summary.count.toLocaleString(),
              size: formatBytes(summary.bytes),
            })}
          </button>
        </div>
      </div>

      {isScanning && (
        <div className="h-1 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full bg-emerald-400 transition-all duration-150"
            style={{ width: `${Math.max(4, pct)}%` }}
          />
        </div>
      )}
    </div>
  );
}
