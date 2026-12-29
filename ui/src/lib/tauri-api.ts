import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  AppStatus,
  DestinationCheck,
  EntryDetail,
  QueryPage,
  QueryRequest,
  RecoverRequest,
  RecoveryProgress,
  RecoveryReport,
  ScanMode,
  ScanProgress,
  ScanSummary,
  SelectionSpec,
  TextPreview,
  VolumeInfo,
} from "../types/ipc";

export async function getAppStatus(): Promise<AppStatus> {
  return invoke<AppStatus>("get_app_status");
}

export async function listVolumes(): Promise<VolumeInfo[]> {
  return invoke<VolumeInfo[]>("list_volumes");
}

export async function startScan(
  volumeGuid: string,
  mode: ScanMode,
  onProgress: (p: ScanProgress) => void
): Promise<ScanSummary> {
  const channel = new Channel<ScanProgress>();
  channel.onmessage = onProgress;
  return invoke<ScanSummary>("start_scan", {
    volumeGuid,
    mode,
    onEvent: channel,
  });
}

export async function cancelScan(): Promise<void> {
  return invoke<void>("cancel_scan");
}

export async function closeSession(): Promise<void> {
  return invoke<void>("close_session");
}

export async function queryEntries(req: QueryRequest): Promise<QueryPage> {
  return invoke<QueryPage>("query_entries", { req });
}

export async function getEntryDetail(sessionId: number, entryId: number): Promise<EntryDetail> {
  return invoke<EntryDetail>("get_entry_detail", { sessionId, entryId });
}

export async function getTextPreview(sessionId: number, entryId: number): Promise<TextPreview> {
  return invoke<TextPreview>("get_text_preview", { sessionId, entryId });
}

export async function validateDestination(
  sessionId: number,
  destPath: string,
  selection: SelectionSpec
): Promise<DestinationCheck> {
  return invoke<DestinationCheck>("validate_destination", {
    sessionId,
    destPath,
    selection,
  });
}

export async function recoverEntries(
  req: RecoverRequest,
  onProgress: (p: RecoveryProgress) => void
): Promise<RecoveryReport> {
  const channel = new Channel<RecoveryProgress>();
  channel.onmessage = onProgress;
  return invoke<RecoveryReport>("recover_entries", {
    req,
    onEvent: channel,
  });
}

export async function cancelRecovery(): Promise<void> {
  return invoke<void>("cancel_recovery");
}

export async function openLastRecoveryDir(): Promise<void> {
  return invoke<void>("open_last_recovery_dir");
}
