import { AlertOctagon, AlertTriangle, ShieldAlert } from "lucide-react";
import { useT } from "../../i18n";
import type { AppStatus, VolumeInfo } from "../../types/ipc";

interface VolumeWarningBannerProps {
  appStatus: AppStatus | null;
  volume: VolumeInfo | null;
}

export function VolumeWarningBanner({ appStatus, volume }: VolumeWarningBannerProps) {
  const t = useT();
  const udfMatchesGuid =
    Boolean(appStatus?.udf_volume_guid) &&
    Boolean(volume?.volume_guid) &&
    appStatus!.udf_volume_guid!.toLowerCase() === volume!.volume_guid.toLowerCase();
  const udfMatchesPhysicalDisk =
    Boolean(volume) &&
    volume!.mount_points.length === 0 &&
    volume!.physical_disk_number !== undefined &&
    volume!.physical_disk_number !== null &&
    Boolean(appStatus?.udf_physical_disks?.includes(volume!.physical_disk_number));
  const udfMatchesVolume = udfMatchesGuid || udfMatchesPhysicalDisk;

  return (
    <div className="space-y-2.5">
      {appStatus && !appStatus.is_elevated && (
        <div className="flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold text-amber-100">{t("warn.notElevated.title")}</p>
            <p className="mt-0.5 leading-relaxed text-amber-200/85">{t("warn.notElevated.body")}</p>
          </div>
        </div>
      )}

      {udfMatchesVolume && (
        <div className="flex items-start gap-3 rounded-lg border border-rose-500/50 bg-rose-500/15 p-3 text-xs text-rose-200">
          <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-100">{t("warn.udfSameVolume.title")}</p>
            <p className="mt-0.5 leading-relaxed text-rose-200/90">
              {t("warn.udfSameVolume.body")}
            </p>
          </div>
        </div>
      )}

      {volume?.trim_likely && (
        <div className="flex items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold text-amber-100">{t("warn.ssdTrim.title")}</p>
            <p className="mt-0.5 leading-relaxed text-amber-200/85">{t("warn.ssdTrim.body")}</p>
          </div>
        </div>
      )}
    </div>
  );
}
