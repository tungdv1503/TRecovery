import { useCallback, useEffect, useRef } from "react";
import { DriveGrid } from "./components/drives/DriveGrid";
import { AppShell } from "./components/layout/AppShell";
import { PreviewDrawer } from "./components/preview/PreviewDrawer";
import { RecoveryModal } from "./components/recovery/RecoveryModal";
import { FileTable } from "./components/scan/FileTable";
import { FilterSidebar } from "./components/scan/FilterSidebar";
import { ScanToolbar } from "./components/scan/ScanToolbar";
import { cancelScan, getAppStatus, listVolumes, startScan } from "./lib/tauri-api";
import { useRecoveryStore } from "./store/recovery-store";

export default function App() {
  const view = useRecoveryStore((s) => s.view);
  const selectedVolume = useRecoveryStore((s) => s.selectedVolume);
  const scanMode = useRecoveryStore((s) => s.scanMode);
  const scanError = useRecoveryStore((s) => s.scanError);
  const setAppStatus = useRecoveryStore((s) => s.setAppStatus);
  const setVolumes = useRecoveryStore((s) => s.setVolumes);
  const setLoadingVolumes = useRecoveryStore((s) => s.setLoadingVolumes);
  const setVolumeError = useRecoveryStore((s) => s.setVolumeError);
  const beginScanState = useRecoveryStore((s) => s.beginScanState);
  const updateScanProgress = useRecoveryStore((s) => s.updateScanProgress);
  const completeScanState = useRecoveryStore((s) => s.completeScanState);
  const failScanState = useRecoveryStore((s) => s.failScanState);
  const scanRunIdRef = useRef(0);

  const loadDrives = useCallback(async () => {
    setLoadingVolumes(true);
    try {
      const [status, vols] = await Promise.all([getAppStatus(), listVolumes()]);
      setAppStatus(status);
      setVolumes(vols);
    } catch (err) {
      const msg =
        typeof err === "object" && err && "message" in err ? String(err.message) : String(err);
      setVolumeError(msg);
    } finally {
      setLoadingVolumes(false);
    }
  }, [setAppStatus, setLoadingVolumes, setVolumeError, setVolumes]);

  useEffect(() => {
    void loadDrives();
  }, [loadDrives]);

  const handleStartScan = useCallback(async () => {
    if (!selectedVolume) return;
    const runId = ++scanRunIdRef.current;
    beginScanState(selectedVolume);
    try {
      const summary = await startScan(selectedVolume.volume_guid, scanMode, (p) => {
        if (scanRunIdRef.current === runId && useRecoveryStore.getState().view === "scan") {
          updateScanProgress(p);
        }
      });
      if (scanRunIdRef.current !== runId || useRecoveryStore.getState().view !== "scan") {
        return;
      }
      completeScanState(
        summary.session_id,
        summary.category_counts,
        summary.live_count,
        summary.deleted_count,
        summary.cancelled,
        summary.bad_sector_warnings
      );
    } catch (err) {
      if (scanRunIdRef.current !== runId || useRecoveryStore.getState().view !== "scan") {
        return;
      }
      const msg =
        typeof err === "object" && err && "message" in err ? String(err.message) : String(err);
      failScanState(msg);
    }
  }, [
    selectedVolume,
    scanMode,
    beginScanState,
    updateScanProgress,
    completeScanState,
    failScanState,
  ]);

  const handleStopScan = useCallback(() => {
    void cancelScan();
  }, []);

  return (
    <AppShell>
      {view === "drives" ? (
        <DriveGrid onRefresh={() => void loadDrives()} onStartScan={() => void handleStartScan()} />
      ) : (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <ScanToolbar
            onStopScan={handleStopScan}
            onRescan={() => void handleStartScan()}
          />
          {scanError && (
            <div className="shrink-0 border-b border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs text-rose-200">
              {scanError}
            </div>
          )}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <FilterSidebar />
            <FileTable />
            <PreviewDrawer />
          </div>
          <RecoveryModal />
        </div>
      )}
    </AppShell>
  );
}
