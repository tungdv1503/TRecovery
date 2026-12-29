import { useEffect, useState } from "react";
import { Play, RefreshCw, SearchCheck, X, Zap } from "lucide-react";
import { useT } from "../../i18n";
import { useRecoveryStore } from "../../store/recovery-store";
import { DriveCard } from "./DriveCard";
import { ScanConfirmModal } from "./ScanConfirmModal";
import { VolumeWarningBanner } from "./VolumeWarningBanner";

interface DriveGridProps {
  onRefresh: () => void;
  onStartScan: () => void;
}

export function DriveGrid({ onRefresh, onStartScan }: DriveGridProps) {
  const t = useT();
  const appStatus = useRecoveryStore((s) => s.appStatus);
  const volumes = useRecoveryStore((s) => s.volumes);
  const loading = useRecoveryStore((s) => s.loadingVolumes);
  const volumeError = useRecoveryStore((s) => s.volumeError);
  const selectedVolume = useRecoveryStore((s) => s.selectedVolume);
  const selectVolume = useRecoveryStore((s) => s.selectVolume);
  const scanMode = useRecoveryStore((s) => s.scanMode);
  const setScanMode = useRecoveryStore((s) => s.setScanMode);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const isKnownFs =
    selectedVolume !== null &&
    (selectedVolume.filesystem === "Ntfs" ||
      selectedVolume.filesystem === "Fat32" ||
      selectedVolume.filesystem === "ExFat" ||
      selectedVolume.filesystem === "Apfs");

  // Deep Scan works even on RAW/formatted (Unknown) volumes; BitLocker & FileVault APFS stay blocked.
  const canScan =
    selectedVolume !== null &&
    selectedVolume.filesystem !== "BitLockerLocked" &&
    selectedVolume.filesystem !== "ApfsEncrypted" &&
    (scanMode === "DeepCarve" || isKnownFs);

  // Close confirmation modal if the selected volume is cleared or becomes unscannable
  useEffect(() => {
    if (!canScan && confirmOpen) {
      setConfirmOpen(false);
    }
  }, [canScan, confirmOpen]);

  const handleConfirmScan = () => {
    setConfirmOpen(false);
    onStartScan();
  };

  return (
    <div className="mx-auto flex h-full w-full max-w-5xl flex-col overflow-y-auto px-6 py-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">{t("drives.heading")}</h2>
          <p className="mt-1 text-xs text-slate-400">{t("drives.subheading")}</p>
        </div>
        <div className="flex items-center gap-2">
          {selectedVolume && (
            <button
              type="button"
              onClick={() => selectVolume(null)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-3.5 w-3.5" />
              {t("drives.deselect")}
            </button>
          )}
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("drives.refresh")}
          </button>
        </div>
      </div>

      <div className="mt-4">
        <VolumeWarningBanner appStatus={appStatus} volume={selectedVolume} />
      </div>

      {volumeError && (
        <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          {volumeError}
        </div>
      )}

      <div className="mt-5 grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
        {volumes.map((v) => {
          const isSelected = selectedVolume?.volume_guid === v.volume_guid;
          return (
            <DriveCard
              key={v.volume_guid}
              volume={v}
              selected={isSelected}
              onSelect={() => selectVolume(isSelected ? null : v)}
            />
          );
        })}
      </div>

      {!loading && volumes.length === 0 && (
        <div className="mt-8 rounded-xl border border-dashed border-slate-800 p-10 text-center text-sm text-slate-500">
          {t("drives.empty")}
        </div>
      )}

      <div className="mt-auto flex flex-col gap-3 border-t border-slate-800/80 pt-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="grid flex-1 grid-cols-1 gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => setScanMode("QuickScan")}
            className={`flex items-start gap-2.5 rounded-lg border p-2.5 text-left transition ${
              scanMode === "QuickScan"
                ? "border-emerald-500/70 bg-emerald-500/10"
                : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
            }`}
          >
            <Zap
              className={`mt-0.5 h-4 w-4 shrink-0 ${
                scanMode === "QuickScan" ? "text-emerald-400" : "text-slate-400"
              }`}
            />
            <div>
              <p className="text-xs font-semibold text-slate-100">{t("drives.mode.quickTitle")}</p>
              <p className="mt-0.5 text-[11px] leading-snug text-slate-400">
                {t("drives.mode.quickDesc")}
              </p>
            </div>
          </button>

          <button
            type="button"
            onClick={() => setScanMode("DeepCarve")}
            className={`flex items-start gap-2.5 rounded-lg border p-2.5 text-left transition ${
              scanMode === "DeepCarve"
                ? "border-sky-500/70 bg-sky-500/10"
                : "border-slate-800 bg-slate-900/60 hover:border-slate-700"
            }`}
          >
            <SearchCheck
              className={`mt-0.5 h-4 w-4 shrink-0 ${
                scanMode === "DeepCarve" ? "text-sky-400" : "text-slate-400"
              }`}
            />
            <div>
              <p className="text-xs font-semibold text-slate-100">{t("drives.mode.deepTitle")}</p>
              <p className="mt-0.5 text-[11px] leading-snug text-slate-400">
                {t("drives.mode.deepDesc")}
              </p>
            </div>
          </button>
        </div>

        <button
          type="button"
          disabled={!canScan}
          onClick={() => setConfirmOpen(true)}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
        >
          <Play className="h-4 w-4 fill-current" />
          {t("drives.scanAction")}
        </button>
      </div>

      <ScanConfirmModal
        open={confirmOpen}
        volume={selectedVolume}
        scanMode={scanMode}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={handleConfirmScan}
      />
    </div>
  );
}
