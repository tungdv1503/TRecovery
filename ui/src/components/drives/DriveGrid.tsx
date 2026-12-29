import { Play, RefreshCw } from "lucide-react";
import { useT } from "../../i18n";
import { useRecoveryStore } from "../../store/recovery-store";
import { DriveCard } from "./DriveCard";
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

  const canScan =
    selectedVolume !== null &&
    (selectedVolume.filesystem === "Ntfs" ||
      selectedVolume.filesystem === "Fat32" ||
      selectedVolume.filesystem === "ExFat");

  return (
    <div className="mx-auto flex h-full w-full max-w-5xl flex-col overflow-y-auto px-6 py-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">{t("drives.heading")}</h2>
          <p className="mt-1 text-xs text-slate-400">{t("drives.subheading")}</p>
        </div>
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

      <div className="mt-4">
        <VolumeWarningBanner appStatus={appStatus} volume={selectedVolume} />
      </div>

      {volumeError && (
        <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          {volumeError}
        </div>
      )}

      <div className="mt-5 grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
        {volumes.map((v) => (
          <DriveCard
            key={v.volume_guid}
            volume={v}
            selected={selectedVolume?.volume_guid === v.volume_guid}
            onSelect={() => selectVolume(v)}
          />
        ))}
      </div>

      {!loading && volumes.length === 0 && (
        <div className="mt-8 rounded-xl border border-dashed border-slate-800 p-10 text-center text-sm text-slate-500">
          {t("drives.empty")}
        </div>
      )}

      <div className="mt-auto flex justify-end border-t border-slate-800/80 pt-5">
        <button
          type="button"
          disabled={!canScan}
          onClick={onStartScan}
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
        >
          <Play className="h-4 w-4 fill-current" />
          {t("drives.scanAction")}
        </button>
      </div>
    </div>
  );
}
