import { useEffect } from "react";
import { Play, ShieldCheck, X } from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes, formatVolumeMountLabel } from "../../lib/formatters";
import type { ScanMode, VolumeInfo } from "../../types/ipc";

interface ScanConfirmModalProps {
  open: boolean;
  volume: VolumeInfo | null;
  scanMode: ScanMode;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ScanConfirmModal({
  open,
  volume,
  scanMode,
  onCancel,
  onConfirm,
}: ScanConfirmModalProps) {
  const t = useT();

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onCancel]);

  if (!open || !volume) return null;

  const mountLabel = formatVolumeMountLabel(volume);
  const volumeTitle = `${mountLabel} (${volume.label || "Local Disk"})`;
  const hasFreeBytes = volume.free_bytes !== null && volume.free_bytes !== undefined;
  const modeTitle =
    scanMode === "QuickScan" ? t("drives.mode.quickTitle") : t("drives.mode.deepTitle");

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="scan-confirm-title"
      onClick={onCancel}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-xs"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 shadow-2xl"
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 id="scan-confirm-title" className="text-sm font-semibold text-slate-100">
            {t("drives.confirm.title")}
          </h2>
          <button
            type="button"
            onClick={onCancel}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          <p className="leading-relaxed text-slate-300">{t("drives.confirm.message")}</p>

          <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-400">{t("drives.confirm.volumeLabel")}</span>
              <span className="truncate font-semibold text-slate-100">{volumeTitle}</span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-400">{t("drives.confirm.modeLabel")}</span>
              <span className="font-semibold text-emerald-300">{modeTitle}</span>
            </div>
            <div className="flex items-center justify-between gap-3 text-[11px] text-slate-400 tabular-nums">
              <span>
                {volume.filesystem} · {volume.media_type}
              </span>
              <span>
                {hasFreeBytes
                  ? t("drives.freeOf", {
                      free: formatBytes(volume.free_bytes ?? 0),
                      total: formatBytes(volume.total_bytes),
                    })
                  : t("drives.totalCapacity", {
                      total: formatBytes(volume.total_bytes),
                    })}
              </span>
            </div>
          </div>

          {scanMode === "DeepCarve" && (
            <div className="flex items-start gap-2 rounded-lg border border-sky-500/35 bg-sky-500/10 p-2.5 text-[11px] leading-relaxed text-sky-200">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
              <span>{t("drives.confirm.deepHint")}</span>
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-slate-800 px-5 py-3">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
          >
            {t("drives.confirm.cancel")}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            {t("drives.confirm.proceed")}
          </button>
        </div>
      </div>
    </div>
  );
}
