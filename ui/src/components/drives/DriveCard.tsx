import { Cpu, HardDrive, Lock, MemoryStick, Usb } from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes, formatVolumeMountLabel } from "../../lib/formatters";
import type { VolumeInfo } from "../../types/ipc";

interface DriveCardProps {
  volume: VolumeInfo;
  selected: boolean;
  onSelect: () => void;
}

export function DriveCard({ volume, selected, onSelect }: DriveCardProps) {
  const t = useT();
  const isBitLocker = volume.filesystem === "BitLockerLocked";
  const isApfsEncrypted = volume.filesystem === "ApfsEncrypted";
  const isLocked = isBitLocker || isApfsEncrypted;
  const isSupported =
    volume.filesystem === "Ntfs" ||
    volume.filesystem === "Fat32" ||
    volume.filesystem === "ExFat" ||
    volume.filesystem === "Apfs";

  const hasFreeBytes = volume.free_bytes !== null && volume.free_bytes !== undefined;
  const usedBytes = hasFreeBytes ? Math.max(0, volume.total_bytes - (volume.free_bytes ?? 0)) : 0;
  const usedPct =
    hasFreeBytes && volume.total_bytes > 0
      ? Math.min(100, (usedBytes / volume.total_bytes) * 100)
      : 0;

  const Icon =
    volume.media_type === "Ssd"
      ? Cpu
      : volume.media_type === "SdCard"
        ? MemoryStick
        : volume.media_type === "UsbFlash" || volume.media_type === "UsbExternal"
          ? Usb
          : HardDrive;

  const mountLabel = formatVolumeMountLabel(volume);
  const fsBadge = isBitLocker
    ? t("drives.bitlockerLocked")
    : isApfsEncrypted
      ? t("drives.apfsEncrypted")
      : volume.filesystem;

  return (
    <button
      type="button"
      aria-pressed={selected}
      title={selected ? t("drives.selectedBadge") : undefined}
      onClick={onSelect}
      className={`group flex flex-col rounded-xl border p-4 text-left transition ${
        selected
          ? "border-emerald-500/80 bg-emerald-500/10 ring-1 ring-emerald-500/40"
          : "border-slate-800 bg-slate-900/70 hover:border-slate-700 hover:bg-slate-900"
      } ${!isSupported ? "opacity-75" : ""}`}
    >
      <div className="flex w-full items-start justify-between gap-2">
        <div className="flex items-center gap-3">
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border ${
              selected
                ? "border-emerald-500/40 bg-emerald-500/20 text-emerald-300"
                : "border-slate-700/80 bg-slate-800/80 text-slate-300"
            }`}
          >
            {isLocked ? <Lock className="h-5 w-5 text-rose-400" /> : <Icon className="h-5 w-5" />}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-base font-semibold text-slate-100">{mountLabel}</span>
              <span className="truncate text-xs text-slate-400">
                {volume.label || "Local Disk"}
              </span>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${
                  isLocked
                    ? "bg-rose-500/15 text-rose-300"
                    : volume.filesystem === "Apfs"
                      ? "bg-sky-500/15 text-sky-300"
                      : "bg-slate-800 text-slate-300"
                }`}
              >
                {fsBadge}
              </span>
              <span className="rounded bg-slate-800/70 px-1.5 py-0.5 text-[10px] font-medium text-slate-400">
                {volume.media_type}
              </span>
              {volume.trim_likely && (
                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                  TRIM
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-4 w-full">
        {hasFreeBytes ? (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full rounded-full ${selected ? "bg-emerald-400" : "bg-slate-500"}`}
              style={{ width: `${usedPct}%` }}
            />
          </div>
        ) : (
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800/80">
            <div
              className={`h-full w-full rounded-full opacity-35 ${selected ? "bg-sky-400" : "bg-slate-600"}`}
            />
          </div>
        )}
        <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-400 tabular-nums">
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
          {!isSupported && !isLocked && (
            <span className="text-amber-400">{t("drives.unsupported")}</span>
          )}
        </div>
      </div>
    </button>
  );
}
