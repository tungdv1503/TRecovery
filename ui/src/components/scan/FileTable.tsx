import { useEffect, useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp, CheckSquare, Square } from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes, formatTimestamp } from "../../lib/formatters";
import { PAGE_SIZE, useRecoveryStore } from "../../store/recovery-store";
import type { SortField } from "../../types/ipc";
import { HealthBadge } from "./HealthBadge";

const ROW_HEIGHT = 38;

function SortIcon({ active, dir }: { active: boolean; dir: "Asc" | "Desc" }) {
  if (!active) return null;
  return dir === "Asc" ? (
    <ArrowUp className="inline h-3 w-3 text-emerald-400" />
  ) : (
    <ArrowDown className="inline h-3 w-3 text-emerald-400" />
  );
}

export function FileTable() {
  const t = useT();
  const scrollRef = useRef<HTMLDivElement>(null);

  const totalMatched = useRecoveryStore((s) => s.totalMatched);
  const pageCache = useRecoveryStore((s) => s.pageCache);
  const sort = useRecoveryStore((s) => s.sort);
  const setSort = useRecoveryStore((s) => s.setSort);
  const ensurePageLoaded = useRecoveryStore((s) => s.ensurePageLoaded);
  const toggleRowSelection = useRecoveryStore((s) => s.toggleRowSelection);
  const selectAllFiltered = useRecoveryStore((s) => s.selectAllFiltered);
  const clearSelection = useRecoveryStore((s) => s.clearSelection);
  const selection = useRecoveryStore((s) => s.selection);
  const previewEntryId = useRecoveryStore((s) => s.previewEntryId);
  const setPreviewEntryId = useRecoveryStore((s) => s.setPreviewEntryId);
  const scanStatus = useRecoveryStore((s) => s.scanStatus);

  const rowVirtualizer = useVirtualizer({
    count: totalMatched,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 15,
  });

  const virtualItems = rowVirtualizer.getVirtualItems();

  // Trigger on-demand backend page loading for visible virtual rows
  useEffect(() => {
    if (virtualItems.length === 0) return;
    const firstPage = Math.floor(virtualItems[0].index / PAGE_SIZE);
    const lastPage = Math.floor(virtualItems[virtualItems.length - 1].index / PAGE_SIZE);
    for (let p = firstPage; p <= lastPage; p++) {
      void ensurePageLoaded(p);
    }
  }, [virtualItems, ensurePageLoaded]);

  const handleSort = (field: SortField) => {
    if (sort.field === field) {
      setSort({ field, dir: sort.dir === "Asc" ? "Desc" : "Asc" });
    } else {
      setSort({ field, dir: "Asc" });
    }
  };

  return (
    <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
      {/* Selection Action Strip */}
      <div className="flex shrink-0 items-center justify-between border-b border-slate-800/80 bg-slate-950 px-3 py-1.5 text-[11px]">
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={totalMatched === 0}
            onClick={selectAllFiltered}
            className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 text-slate-300 transition hover:border-emerald-500/50 hover:text-emerald-300 disabled:opacity-40"
          >
            {t("table.selectAllFiltered")}
          </button>
          <button
            type="button"
            onClick={clearSelection}
            className="rounded border border-slate-800 px-2 py-0.5 text-slate-400 transition hover:text-slate-200"
          >
            {t("table.clearSelection")}
          </button>
        </div>
      </div>

      {/* Column Headers */}
      <div className="grid shrink-0 grid-cols-[36px_minmax(180px,2fr)_minmax(140px,1.5fr)_96px_96px_118px] items-center border-b border-slate-800 bg-slate-900/90 px-2 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        <span />
        <button type="button" onClick={() => handleSort("Name")} className="flex items-center gap-1 text-left hover:text-slate-200">
          {t("table.col.name")} <SortIcon active={sort.field === "Name"} dir={sort.dir} />
        </button>
        <button type="button" onClick={() => handleSort("Path")} className="flex items-center gap-1 text-left hover:text-slate-200">
          {t("table.col.path")} <SortIcon active={sort.field === "Path"} dir={sort.dir} />
        </button>
        <button type="button" onClick={() => handleSort("Size")} className="flex items-center justify-end gap-1 pr-3 text-right hover:text-slate-200">
          {t("table.col.size")} <SortIcon active={sort.field === "Size"} dir={sort.dir} />
        </button>
        <button type="button" onClick={() => handleSort("ModifiedAt")} className="flex items-center gap-1 text-left hover:text-slate-200">
          {t("table.col.modified")} <SortIcon active={sort.field === "ModifiedAt"} dir={sort.dir} />
        </button>
        <button type="button" onClick={() => handleSort("Health")} className="flex items-center gap-1 text-left hover:text-slate-200">
          {t("table.col.health")} <SortIcon active={sort.field === "Health"} dir={sort.dir} />
        </button>
      </div>

      {/* Virtualized Rows */}
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-y-auto bg-slate-950">
        {totalMatched === 0 && scanStatus !== "scanning" ? (
          <div className="flex h-full items-center justify-center p-8 text-xs text-slate-500">
            {t("table.empty")}
          </div>
        ) : (
          <div
            style={{
              height: `${rowVirtualizer.getTotalSize()}px`,
              width: "100%",
              position: "relative",
            }}
          >
            {virtualItems.map((vRow) => {
              const pageIdx = Math.floor(vRow.index / PAGE_SIZE);
              const rowInPage = vRow.index % PAGE_SIZE;
              const item = pageCache.get(pageIdx)?.[rowInPage];

              if (!item) {
                return (
                  <div
                    key={vRow.key}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className="flex items-center border-b border-slate-900 px-4 text-xs text-slate-600"
                  >
                    ...
                  </div>
                );
              }

              const checked =
                selection.mode === "explicit"
                  ? selection.explicitIds.has(item.id)
                  : !selection.excludedIds.has(item.id);
              const activePreview = previewEntryId === item.id;

              return (
                <div
                  key={vRow.key}
                  onClick={() => setPreviewEntryId(item.id)}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${vRow.size}px`,
                    transform: `translateY(${vRow.start}px)`,
                  }}
                  className={`grid cursor-pointer grid-cols-[36px_minmax(180px,2fr)_minmax(140px,1.5fr)_96px_96px_118px] items-center border-b border-slate-900/90 px-2 text-xs transition ${
                    activePreview
                      ? "bg-emerald-500/12"
                      : checked
                        ? "bg-slate-800/60"
                        : "hover:bg-slate-900/70"
                  }`}
                >
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleRowSelection(item);
                    }}
                    className="flex h-full items-center justify-center text-slate-400 hover:text-emerald-400"
                  >
                    {checked ? (
                      <CheckSquare className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <Square className="h-4 w-4" />
                    )}
                  </button>

                  <span className="flex min-w-0 items-center gap-1.5 pr-2 font-medium text-slate-100" title={item.name}>
                    {!item.is_deleted && (
                      <span className="shrink-0 rounded border border-sky-500/40 bg-sky-500/15 px-1 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-sky-300">
                        {t("badge.live")}
                      </span>
                    )}
                    <span className="truncate">{item.name}</span>
                  </span>

                  <span
                    className={`truncate pr-2 text-[11px] ${
                      item.is_lost_file ? "text-amber-300/80" : "text-slate-400"
                    }`}
                    title={item.dir_path}
                  >
                    {item.dir_path || "\\"}
                  </span>

                  <span className="pr-3 text-right text-[11px] text-slate-300 tabular-nums">
                    {formatBytes(item.size)}
                  </span>

                  <span className="text-[11px] text-slate-400 tabular-nums">
                    {formatTimestamp(item.modified_at)}
                  </span>

                  <div>
                    <HealthBadge health={item.health} />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
