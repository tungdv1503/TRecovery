/**
 * Builds the Windows WebView2 Tauri v2 custom protocol URL for raster image previews.
 * Strictly session-scoped (`/<session_id>/entry/<entry_id>`) so stale sessions return 404.
 */
export function buildImagePreviewUrl(sessionId: number, entryId: number): string {
  return `http://preview.localhost/${sessionId}/entry/${entryId}`;
}
