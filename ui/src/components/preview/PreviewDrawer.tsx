import { useEffect, useState } from "react";
import { Check, Copy, EyeOff, FileText, X } from "lucide-react";
import { useT } from "../../i18n";
import { formatBytes } from "../../lib/formatters";
import { buildImagePreviewUrl } from "../../lib/preview-url";
import { getEntryDetail, getTextPreview } from "../../lib/tauri-api";
import { useRecoveryStore } from "../../store/recovery-store";
import type { EntryDetail, TextPreview } from "../../types/ipc";
import { HealthBadge } from "../scan/HealthBadge";

export function PreviewDrawer() {
  const t = useT();
  const sessionId = useRecoveryStore((s) => s.sessionId);
  const entryId = useRecoveryStore((s) => s.previewEntryId);
  const setPreviewEntryId = useRecoveryStore((s) => s.setPreviewEntryId);

  const [detail, setDetail] = useState<EntryDetail | null>(null);
  const [textPreview, setTextPreview] = useState<TextPreview | null>(null);
  const [loadingText, setLoadingText] = useState(false);
  const [imageFailed, setImageFailed] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPreviewEntryId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setPreviewEntryId]);

  useEffect(() => {
    if (sessionId === null || entryId === null) {
      setDetail(null);
      setTextPreview(null);
      return;
    }

    let cancelled = false;
    setDetail(null);
    setTextPreview(null);
    setImageFailed(false);
    setCopied(false);

    void (async () => {
      try {
        const d = await getEntryDetail(sessionId, entryId);
        if (cancelled) return;
        setDetail(d);
        if (d.preview_kind === "text") {
          setLoadingText(true);
          try {
            const tp = await getTextPreview(sessionId, entryId);
            if (!cancelled) setTextPreview(tp);
          } finally {
            if (!cancelled) setLoadingText(false);
          }
        }
      } catch {
        if (!cancelled) setDetail(null);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [sessionId, entryId]);

  if (entryId === null || sessionId === null) return null;

  const copyText = async () => {
    if (!textPreview) return;
    try {
      await navigator.clipboard.writeText(textPreview.text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <aside className="flex w-80 shrink-0 flex-col border-l border-slate-800 bg-slate-900/70">
      <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2.5">
        <div>
          <h3 className="text-xs font-semibold text-slate-100">{t("preview.title")}</h3>
          <p className="text-[10px] text-slate-400">{t("preview.ramNote")}</p>
        </div>
        <button
          type="button"
          onClick={() => setPreviewEntryId(null)}
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-3.5">
        {detail && (
          <>
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-1.5">
                {!detail.is_deleted && (
                  <span className="shrink-0 rounded border border-sky-500/40 bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-sky-300">
                    {t("badge.live")}
                  </span>
                )}
                <p className="truncate text-xs font-semibold text-slate-100" title={detail.name}>
                  {detail.name}
                </p>
              </div>
              <HealthBadge health={detail.health} />
            </div>

            {/* Preview Viewport */}
            <div className="mb-4 overflow-hidden rounded-lg border border-slate-800 bg-slate-950">
              {detail.preview_kind === "image" && !imageFailed ? (
                <img
                  src={buildImagePreviewUrl(sessionId, detail.id)}
                  alt={detail.name}
                  onError={() => setImageFailed(true)}
                  className="max-h-60 w-full object-contain bg-slate-950 p-2"
                />
              ) : detail.preview_kind === "image" && imageFailed ? (
                <div className="flex flex-col items-center gap-2 p-6 text-center text-xs text-amber-300/90">
                  <EyeOff className="h-5 w-5" />
                  <p>{t("preview.imageError")}</p>
                </div>
              ) : detail.preview_kind === "text" && loadingText ? (
                <div className="p-6 text-center text-xs text-slate-400">...</div>
              ) : detail.preview_kind === "text" && textPreview ? (
                <div className="flex flex-col">
                  <div className="flex items-center justify-between border-b border-slate-800 px-2.5 py-1.5 text-[10px] text-slate-400">
                    <span className="flex items-center gap-1">
                      <FileText className="h-3 w-3" />
                      {textPreview.truncated ? t("preview.truncated") : "UTF-8"}
                    </span>
                    <button
                      type="button"
                      onClick={() => void copyText()}
                      className="inline-flex items-center gap-1 text-slate-300 hover:text-emerald-300"
                    >
                      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copied ? t("preview.copied") : t("preview.copyText")}
                    </button>
                  </div>
                  {/* Rendered strictly as a plain React text node — never dangerouslySetInnerHTML */}
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all p-2.5 font-mono text-[11px] leading-relaxed text-slate-200 select-text">
                    {textPreview.text}
                  </pre>
                </div>
              ) : (
                <div className="flex flex-col items-center gap-2 p-6 text-center text-xs text-slate-500">
                  <EyeOff className="h-5 w-5" />
                  <p>{t("preview.unavailable")}</p>
                </div>
              )}
            </div>

            {/* Metadata Details */}
            <dl className="space-y-2 text-[11px]">
              <div>
                <dt className="text-slate-500">{t("preview.meta.path")}</dt>
                <dd className="mt-0.5 break-all text-slate-200 select-text">
                  {detail.dir_path || "\\"}
                </dd>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <dt className="text-slate-500">{t("preview.meta.size")}</dt>
                  <dd className="mt-0.5 text-slate-200 tabular-nums">{formatBytes(detail.size)}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">{t("preview.meta.extents")}</dt>
                  <dd className="mt-0.5 text-slate-200 tabular-nums">{detail.extent_count}</dd>
                </div>
              </div>
              <div>
                <dt className="text-slate-500">{t("preview.meta.storage")}</dt>
                <dd className="mt-0.5 font-mono text-[10px] text-slate-300">{detail.storage_kind}</dd>
              </div>
              {detail.health_note && (
                <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2 text-amber-200">
                  <dt className="font-semibold text-amber-100">{t("preview.meta.note")}</dt>
                  <dd className="mt-0.5 leading-relaxed">{detail.health_note}</dd>
                </div>
              )}
            </dl>
          </>
        )}
      </div>
    </aside>
  );
}
