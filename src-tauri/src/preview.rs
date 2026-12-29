//! Zero-temp-file RAM-only raster image preview protocol (`http://preview.localhost/<session_id>/entry/<id>`).
//! Enforces GET-only, Semaphore(2), raster allowlist (SVG excluded), 20 MB cap, and 8192x8192 dimension guard.

use crate::state::AppState;
use std::sync::Arc;
use tauri::http::{Method, Request, Response, StatusCode};
use tauri::{Manager, UriSchemeContext, UriSchemeResponder};
use trecovery_core::recovery::read_entry_bounded;

pub const MAX_IMAGE_PREVIEW_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_IMAGE_DIMENSION: usize = 8192;

/// Parses strictly `/<session_id>/entry/<entry_id>`.
pub fn parse_preview_route(path: &str) -> Option<(u64, u32)> {
    let trimmed = path.trim_start_matches('/');
    let mut parts = trimmed.split('/');
    let session_id = parts.next()?.parse::<u64>().ok()?;
    if parts.next()? != "entry" {
        return None;
    }
    let entry_id = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((session_id, entry_id))
}

/// Returns MIME type for safe raster preview formats ONLY. Explicitly excludes SVG to prevent XSS.
pub fn raster_mime_for_filename(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "bmp" => Some("image/bmp"),
        _ => None,
    }
}

/// Checks compressed image header dimensions before handing bytes to WebView2 (defeats decompression bombs).
pub fn validate_image_dimensions(bytes: &[u8]) -> Result<(), &'static str> {
    let dim = imagesize::blob_size(bytes).map_err(|_| "corrupt or unrecognized image header")?;
    if dim.width == 0 || dim.height == 0 {
        return Err("image has zero dimension");
    }
    if dim.width > MAX_IMAGE_DIMENSION || dim.height > MAX_IMAGE_DIMENSION {
        return Err("image dimensions exceed 8192x8192 safety limit");
    }
    Ok(())
}

/// Async Tauri URI scheme handler registered for `preview://`.
pub fn handle_preview_request<R: tauri::Runtime>(
    ctx: UriSchemeContext<'_, R>,
    request: Request<Vec<u8>>,
    responder: UriSchemeResponder,
) {
    if request.method() != Method::GET {
        responder.respond(status_response(StatusCode::METHOD_NOT_ALLOWED, "GET only"));
        return;
    }

    let Some((req_session_id, entry_id)) = parse_preview_route(request.uri().path()) else {
        responder.respond(status_response(StatusCode::BAD_REQUEST, "Invalid preview route"));
        return;
    };

    let app_handle = ctx.app_handle().clone();
    tauri::async_runtime::spawn(async move {
        let state = app_handle.state::<AppState>();
        let Ok(_permit) = state.preview_semaphore.clone().acquire_owned().await else {
            responder.respond(status_response(StatusCode::SERVICE_UNAVAILABLE, "Preview busy"));
            return;
        };

        let (reader, session) = {
            let guard = state.active_session.read().await;
            let Some(active) = guard.as_ref() else {
                responder.respond(status_response(StatusCode::NOT_FOUND, "No active session"));
                return;
            };
            if active.session_id != req_session_id {
                responder.respond(status_response(StatusCode::NOT_FOUND, "Stale session"));
                return;
            }
            (Arc::clone(&active.reader), Arc::clone(&active.session))
        };

        let Some(entry) = session.get_entry(entry_id) else {
            responder.respond(status_response(StatusCode::NOT_FOUND, "Entry not found"));
            return;
        };

        let Some(mime) = raster_mime_for_filename(&entry.name) else {
            responder.respond(status_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Unsupported preview format",
            ));
            return;
        };

        if entry.size == 0 || entry.size > MAX_IMAGE_PREVIEW_BYTES as u64 {
            responder.respond(status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Image exceeds 20 MB preview limit",
            ));
            return;
        }

        let read_res = tokio::task::spawn_blocking(move || {
            let Some(e) = session.get_entry(entry_id) else {
                return Err("Entry vanished".to_string());
            };
            let bytes = read_entry_bounded(e, reader.as_ref(), MAX_IMAGE_PREVIEW_BYTES)
                .map_err(|err| err.to_string())?;
            validate_image_dimensions(&bytes).map_err(|msg| msg.to_string())?;
            Ok(bytes)
        })
        .await;

        match read_res {
            Ok(Ok(bytes)) => {
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("Content-Type", mime)
                    .header("Cache-Control", "no-store")
                    .header("X-Content-Type-Options", "nosniff")
                    .body(bytes)
                    .unwrap_or_else(|_| status_response(StatusCode::INTERNAL_SERVER_ERROR, "Error"));
                responder.respond(resp);
            }
            Ok(Err(msg)) => {
                responder.respond(status_response(StatusCode::UNPROCESSABLE_ENTITY, &msg));
            }
            Err(_) => {
                responder.respond(status_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Preview worker failed",
                ));
            }
        }
    });
}

fn status_response(status: StatusCode, msg: &str) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(msg.as_bytes().to_vec())
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_parser_enforces_exact_session_and_entry_ids() {
        assert_eq!(parse_preview_route("/12/entry/45"), Some((12, 45)));
        assert_eq!(parse_preview_route("/entry/45"), None);
        assert_eq!(parse_preview_route("/12/entry/45/extra"), None);
        assert_eq!(parse_preview_route("/../Windows/win.ini"), None);
    }

    #[test]
    fn raster_allowlist_excludes_svg_and_scripts() {
        assert_eq!(raster_mime_for_filename("photo.JPG"), Some("image/jpeg"));
        assert_eq!(raster_mime_for_filename("pic.png"), Some("image/png"));
        assert_eq!(raster_mime_for_filename("vector.svg"), None);
        assert_eq!(raster_mime_for_filename("page.html"), None);
    }

    #[test]
    fn decompression_bomb_header_rejected() {
        // Minimal PNG header claiming 16384 x 16384 pixels
        let mut fake_png = vec![0u8; 32];
        fake_png[0..8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        fake_png[8..12].copy_from_slice(&13u32.to_be_bytes());
        fake_png[12..16].copy_from_slice(b"IHDR");
        fake_png[16..20].copy_from_slice(&16384u32.to_be_bytes());
        fake_png[20..24].copy_from_slice(&16384u32.to_be_bytes());
        assert!(validate_image_dimensions(&fake_png).is_err());
    }
}
