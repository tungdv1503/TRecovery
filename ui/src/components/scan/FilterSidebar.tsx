import {
  Archive,
  File,
  FileCheck2,
  FileText,
  Film,
  FolderSearch,
  Image as ImageIcon,
  Layers,
  Music,
  Trash2,
} from "lucide-react";
import { useT } from "../../i18n";
import { useRecoveryStore } from "../../store/recovery-store";
import type { EntryStatusFilter, FileCategory, RecoveryHealth } from "../../types/ipc";

const CATEGORIES: Array<{
  key: FileCategory | null;
  countKey: keyof ReturnType<typeof useRecoveryStore.getState>["categoryCounts"];
  icon: typeof Layers;
}> = [
  { key: null, countKey: "all", icon: Layers },
  { key: "Images", countKey: "images", icon: ImageIcon },
  { key: "Documents", countKey: "documents", icon: FileText },
  { key: "Video", countKey: "video", icon: Film },
  { key: "Audio", countKey: "audio", icon: Music },
  { key: "Archives", countKey: "archives", icon: Archive },
  { key: "Other", countKey: "other", icon: File },
];

const HEALTH_OPTIONS: RecoveryHealth[] = [
  "Good",
  "Partial",
  "TrimmedSuspected",
  "Overwritten",
  "Unsupported",
];

export function FilterSidebar() {
  const t = useT();
  const filter = useRecoveryStore((s) => s.filter);
  const counts = useRecoveryStore((s) => s.categoryCounts);
  const liveCount = useRecoveryStore((s) => s.liveCount);
  const deletedCount = useRecoveryStore((s) => s.deletedCount);
  const setFilter = useRecoveryStore((s) => s.setFilter);

  const toggleHealth = (h: RecoveryHealth) => {
    const current = filter.health ?? [];
    const next = current.includes(h) ? current.filter((x) => x !== h) : [...current, h];
    setFilter({ health: next.length > 0 ? next : null });
  };

  const stateOptions: Array<{
    key: EntryStatusFilter;
    label: string;
    count: number;
    icon: typeof Layers;
  }> = [
    { key: "All", label: t("filter.stateAll"), count: liveCount + deletedCount, icon: Layers },
    { key: "LiveOnly", label: t("filter.stateLive"), count: liveCount, icon: FileCheck2 },
    { key: "DeletedOnly", label: t("filter.stateDeleted"), count: deletedCount, icon: Trash2 },
  ];

  return (
    <aside className="flex w-56 shrink-0 flex-col gap-5 overflow-y-auto border-r border-slate-800 bg-slate-900/40 p-3.5">
      {liveCount > 0 && (
        <div>
          <h3 className="mb-2 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            {t("filter.state")}
          </h3>
          <div className="space-y-0.5">
            {stateOptions.map(({ key, label, count, icon: Icon }) => {
              const active = filter.entry_status === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter({ entry_status: key })}
                  className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-xs transition ${
                    active
                      ? key === "LiveOnly"
                        ? "bg-sky-500/15 font-medium text-sky-300"
                        : "bg-emerald-500/15 font-medium text-emerald-300"
                      : "text-slate-300 hover:bg-slate-800/70"
                  }`}
                >
                  <span className="flex items-center gap-2">
                    <Icon className="h-3.5 w-3.5 opacity-80" />
                    {label}
                  </span>
                  <span className="text-[11px] text-slate-400 tabular-nums">
                    {count.toLocaleString()}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      <div>
        <h3 className="mb-2 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
          {t("filter.categories")}
        </h3>
        <div className="space-y-0.5">
          {CATEGORIES.map(({ key, countKey, icon: Icon }) => {
            const active = filter.category === key;
            const label = key ? t(`filter.${key}`) : t("filter.all");
            return (
              <button
                key={key ?? "all"}
                type="button"
                onClick={() => setFilter({ category: key })}
                className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-xs transition ${
                  active
                    ? "bg-emerald-500/15 font-medium text-emerald-300"
                    : "text-slate-300 hover:bg-slate-800/70"
                }`}
              >
                <span className="flex items-center gap-2">
                  <Icon className="h-3.5 w-3.5 opacity-80" />
                  {label}
                </span>
                <span className="text-[11px] text-slate-400 tabular-nums">
                  {counts[countKey].toLocaleString()}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <div>
        <h3 className="mb-2 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
          {t("filter.health")}
        </h3>
        <div className="flex flex-wrap gap-1.5 px-1">
          {HEALTH_OPTIONS.map((h) => {
            const active = filter.health?.includes(h) ?? false;
            return (
              <button
                key={h}
                type="button"
                onClick={() => toggleHealth(h)}
                className={`rounded-md border px-2 py-1 text-[11px] transition ${
                  active
                    ? "border-emerald-500/60 bg-emerald-500/20 text-emerald-200"
                    : "border-slate-700/80 bg-slate-900 text-slate-400 hover:border-slate-600 hover:text-slate-200"
                }`}
              >
                {t(`health.${h}`)}
              </button>
            );
          })}
        </div>
      </div>

      <div>
        <h3 className="mb-2 px-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
          {t("filter.scope")}
        </h3>
        <div className="space-y-1">
          <button
            type="button"
            onClick={() => setFilter({ lost_files_only: false })}
            className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition ${
              !filter.lost_files_only
                ? "bg-slate-800 font-medium text-slate-100"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <FolderSearch className="h-3.5 w-3.5" />
            {t("filter.allPaths")}
          </button>
          <button
            type="button"
            onClick={() => setFilter({ lost_files_only: true })}
            className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition ${
              filter.lost_files_only
                ? "bg-amber-500/15 font-medium text-amber-200"
                : "text-slate-400 hover:bg-slate-800/60"
            }`}
          >
            <FolderSearch className="h-3.5 w-3.5" />
            {t("filter.lostOnly")}
          </button>
        </div>
      </div>
    </aside>
  );
}
