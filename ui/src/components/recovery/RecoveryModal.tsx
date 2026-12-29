import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertOctagon,
  CheckCircle2,
  Copy,
  FolderOpen,
  ShieldCheck,
  X,
} from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes } from "../../lib/formatters";
import {
  cancelRecovery,
  openLastRecoveryDir,
  recoverEntries,
  validateDestination,
} from "../../lib/tauri-api";
import { useRecoveryStore } from "../../store/recovery-store";
import type {
  DestinationCheck,
  RecoveryProgress,
  RecoveryReport,
} from "../../types/ipc";

export function RecoveryModal() {
  const t = useT();
  const isOpen = useRecoveryStore((s) => s.recoveryModalOpen);
  const setOpen = useRecoveryStore((s) => s.setRecoveryModalOpen);
  const sessionId = useRecoveryStore((s) => s.sessionId);
  const totalMatched = useRecoveryStore((s) => s.totalMatched);
  const totalMatchedBytes = useRecoveryStore((s) => s.totalMatchedBytes);
  const selection = useRecoveryStore((s) => s.selection);
  const buildSelectionSpec = useRecoveryStore((s) => s.buildSelectionSpec);

  const [destPath, setDestPath] = useState("");
  const [preserveTree, setPreserveTree] = useState(true);
  const [check, setCheck] = useState<DestinationCheck | null>(null);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<RecoveryProgress | null>(null);
  const [report, setReport] = useState<RecoveryReport | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [openDirError, setOpenDirError] = useState<string | null>(null);

  // Re-validate or reset stale validation check whenever modal opens or session changes
  useEffect(() => {
    if (!isOpen || sessionId === null) return;
    setReport(null);
    setRunError(null);
    setOpenDirError(null);
    if (!destPath) {
      setCheck(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const res = await validateDestination(sessionId, destPath, buildSelectionSpec());
        if (!cancelled) setCheck(res);
      } catch {
        if (!cancelled) setCheck(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [isOpen, sessionId, destPath, selection, buildSelectionSpec]);

  if (!isOpen || sessionId === null) return null;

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

  const handleBrowse = async () => {
    const picked = await open({ directory: true, multiple: false });
    if (typeof picked !== "string" || !picked) return;
    setDestPath(picked);
    setReport(null);
    setRunError(null);
    setOpenDirError(null);
    try {
      const res = await validateDestination(sessionId, picked, buildSelectionSpec());
      setCheck(res);
    } catch (err) {
      const msg = typeof err === "object" && err && "message" in err ? String(err.message) : String(err);
      setCheck({
        allowed: false,
        error_code: "VALIDATION_ERROR",
        message: msg,
        destination_volume_guid: null,
        free_bytes: null,
        destination_fs: null,
      });
    }
  };

  const handleStart = async () => {
    if (!destPath || !check?.allowed) return;
    setRunning(true);
    setRunError(null);
    setReport(null);
    setProgress({
      files_done: 0,
      files_total: summary.count,
      bytes_written: 0,
      bytes_total: summary.bytes,
      current_file: "",
    });
    try {
      const rep = await recoverEntries(
        {
          session_id: sessionId,
          dest_path: destPath,
          selection: buildSelectionSpec(),
          preserve_tree: preserveTree,
        },
        (p) => setProgress(p)
      );
      setReport(rep);
    } catch (err) {
      const msg = typeof err === "object" && err && "message" in err ? String(err.message) : String(err);
      setRunError(msg);
    } finally {
      setRunning(false);
    }
  };

  const handleOpenFolder = async () => {
    setOpenDirError(null);
    try {
      await openLastRecoveryDir();
    } catch (err) {
      const msg = typeof err === "object" && err && "message" in err ? String(err.message) : String(err);
      setOpenDirError(msg);
    }
  };

  const handleCopyDest = async () => {
    if (!destPath) return;
    try {
      await navigator.clipboard.writeText(destPath);
    } catch {
      // ignore
    }
  };

  const handleClose = () => {
    if (running) return;
    setOpen(false);
    setReport(null);
    setRunError(null);
    setOpenDirError(null);
  };

  const pct =
    progress && progress.bytes_total > 0
      ? Math.min(100, Math.round((progress.bytes_written / progress.bytes_total) * 100))
      : 0;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-xs">
      <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">{t("recover.title")}</h2>
            <p className="mt-0.5 text-[11px] text-slate-400">{t("recover.subtitle")}</p>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={handleClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          {/* Destination Picker */}
          <div>
            <label className="mb-1.5 block font-medium text-slate-300">
              {t("recover.destLabel")}
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                readOnly
                value={destPath}
                placeholder="D:\RecoveredFiles"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 placeholder-slate-600"
              />
              <button
                type="button"
                disabled={running}
                onClick={() => void handleBrowse()}
                className="rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 font-medium text-slate-100 hover:bg-slate-700 disabled:opacity-40"
              >
                {t("recover.browse")}
              </button>
            </div>
          </div>

          {/* Hard Guard Feedback */}
          {check && !check.allowed && (
            <div className="flex items-start gap-2.5 rounded-lg border border-rose-500/50 bg-rose-500/15 p-3 text-rose-200">
              <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <p className="leading-relaxed">{check.message}</p>
            </div>
          )}

          {check?.allowed && (
            <div className="flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-2.5 text-emerald-200">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
              <span>
                {t("recover.guardOk", {
                  free: check.free_bytes !== null ? formatBytes(check.free_bytes) : "—",
                })}
              </span>
            </div>
          )}

          <label className="flex cursor-pointer items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={preserveTree}
              disabled={running}
              onChange={(e) => setPreserveTree(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 accent-emerald-500"
            />
            {t("recover.preserveTree")}
          </label>

          {/* Progress */}
          {running && progress && (
            <div className="space-y-1.5 rounded-lg border border-slate-800 bg-slate-950 p-3">
              <div className="flex justify-between text-[11px] text-slate-300 tabular-nums">
                <span>
                  {t("recover.inProgress", {
                    done: progress.files_done,
                    total: progress.files_total,
                  })}
                </span>
                <span>{pct}%</span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-emerald-400 transition-all duration-150"
                  style={{ width: `${pct}%` }}
                />
              </div>
              {progress.current_file && (
                <p className="truncate text-[10px] text-slate-500">{progress.current_file}</p>
              )}
            </div>
          )}

          {runError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-200">
              {runError}
            </div>
          )}

          {/* Completion Summary */}
          {report && (
            <div className="space-y-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3.5">
              <div className="flex items-center gap-2 font-semibold text-emerald-200">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                {t("recover.doneTitle")}
              </div>
              <p className="text-emerald-100/90 tabular-nums">
                {t("recover.doneStats", {
                  ok: report.succeeded,
                  fail: report.failed.length,
                  bytes: formatBytes(report.total_bytes_written),
                })}
              </p>

              {report.failed.length > 0 && (
                <ul className="max-h-28 space-y-1 overflow-y-auto rounded bg-slate-950/70 p-2 text-[11px] text-amber-200">
                  {report.failed.slice(0, 20).map((f) => (
                    <li key={f.entry_id} className="truncate">
                      • {f.file_name}: {f.reason}
                    </li>
                  ))}
                </ul>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                {report.succeeded > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleOpenFolder()}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    {t("recover.openFolder")}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleCopyDest()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
                >
                  <Copy className="h-3.5 w-3.5" />
                  {t("recover.copyPath")}
                </button>
              </div>
              {openDirError && <p className="text-[11px] text-amber-300">{openDirError}</p>}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-slate-800 px-5 py-3">
          {running ? (
            <button
              type="button"
              onClick={() => void cancelRecovery()}
              className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
            >
              {t("recover.cancel")}
            </button>
          ) : (
            <>
              <button
                type="button"
                onClick={handleClose}
                className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                {t("recover.close")}
              </button>
              {!report && (
                <button
                  type="button"
                  disabled={!check?.allowed || !destPath}
                  onClick={() => void handleStart()}
                  className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
                >
                  {t("recover.start")}
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
