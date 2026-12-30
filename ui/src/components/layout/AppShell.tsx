import type { ReactNode } from "react";
import { ArrowLeft, Globe, ShieldAlert, ShieldCheck, Usb } from "lucide-react";
import pkg from "../../../package.json";
import { useI18nStore, useT } from "../../i18n";
import { useRecoveryStore } from "../../store/recovery-store";

interface AppShellProps {
  children: ReactNode;
}

export function AppShell({ children }: AppShellProps) {
  const t = useT();
  const { locale, toggleLocale } = useI18nStore();
  const appStatus = useRecoveryStore((s) => s.appStatus);
  const view = useRecoveryStore((s) => s.view);
  const scanStatus = useRecoveryStore((s) => s.scanStatus);
  const enterDriveSelection = useRecoveryStore((s) => s.enterDriveSelection);

  return (
    <div className="flex h-screen w-screen flex-col bg-slate-950 text-slate-100">
      <header className="flex h-14 shrink-0 items-center justify-between border-b border-slate-800/90 bg-slate-900/80 px-5">
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 ring-1 ring-emerald-500/40">
            <span className="text-sm font-bold tracking-tight text-emerald-400">TR</span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-semibold leading-none tracking-tight text-slate-100">
                {t("app.title")}
              </h1>
              <span className="rounded border border-slate-700/80 bg-slate-800/80 px-1.5 py-0.5 text-[10px] font-medium leading-none text-slate-300 tabular-nums">
                v{appStatus?.app_version ?? pkg.version}
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">{t("app.subtitle")}</p>
          </div>

          {view === "scan" && (
            <button
              type="button"
              disabled={scanStatus === "scanning"}
              onClick={() => void enterDriveSelection()}
              className="ml-4 inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t("app.backToDrives")}
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {appStatus?.is_portable && (
            <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-300">
              <Usb className="h-3 w-3" />
              {t("app.badge.portable")}
            </span>
          )}

          {appStatus && (
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                appStatus.is_elevated
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/40 bg-amber-500/15 text-amber-300"
              }`}
            >
              {appStatus.is_elevated ? (
                <ShieldCheck className="h-3 w-3" />
              ) : (
                <ShieldAlert className="h-3 w-3" />
              )}
              {appStatus.is_elevated ? t("app.badge.admin") : t("app.badge.noAdmin")}
            </span>
          )}

          <button
            type="button"
            onClick={toggleLocale}
            title="Switch Language / Đổi ngôn ngữ"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-800/60 px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
          >
            <Globe className="h-3.5 w-3.5" />
            {locale.toUpperCase()}
          </button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">{children}</div>
    </div>
  );
}
