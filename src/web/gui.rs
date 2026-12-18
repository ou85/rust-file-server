use super::{
    error::{ApiError, ApiResult},
    guess_mime, percent_encode_filename,
};
use axum::{
    http::{HeaderValue, header},
    response::{Html, IntoResponse, Response},
};

pub(super) fn video_page(filename: &str, id: &str) -> ApiResult<Response> {
    let mime = guess_mime(filename);
    if !mime.starts_with("video/") {
        return Err(ApiError::NotFound("Video file not found"));
    }

    let title = escape_html(filename);
    let stream_url = format!("/files/{}/stream", percent_encode_filename(id));
    let page = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · RSFS</title>
<style>
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; display: grid; grid-template-rows: auto 1fr; background: #171715; color: #f7f7f5; font: 15px system-ui, sans-serif; }}
header {{ padding: 14px 20px; border-bottom: 1px solid #3b3b38; overflow-wrap: anywhere; }}
main {{ min-height: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; padding: 20px; }}
video {{ display: block; width: min(100%, 1200px); max-height: calc(100vh - 130px); background: #000; }}
</style></head><body><header>{title}</header><main>
<video controls autoplay preload="metadata" playsinline><source src="{stream_url}" type="{mime}">This browser cannot play this video format.</video>
</main></body></html>"#,
    );
    let mut response = Html(page).into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; media-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

pub(super) fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn icon(name: &str) -> ApiResult<impl IntoResponse> {
    let (bytes, content_type) = match name {
        "cancel.png" => (
            include_bytes!("../../assets/icons/cancel.png").as_slice(),
            "image/png",
        ),
        "delete.png" => (
            include_bytes!("../../assets/icons/delete.png").as_slice(),
            "image/png",
        ),
        "download.png" => (
            include_bytes!("../../assets/icons/download.png").as_slice(),
            "image/png",
        ),
        "cancel-48.gif" => (
            include_bytes!("../../assets/icons/cancel-48.gif").as_slice(),
            "image/gif",
        ),
        "cancel-static.png" => (
            include_bytes!("../../assets/icons/cancel-static.png").as_slice(),
            "image/png",
        ),
        "trash-48.gif" => (
            include_bytes!("../../assets/icons/trash-48.gif").as_slice(),
            "image/gif",
        ),
        "trash-static.png" => (
            include_bytes!("../../assets/icons/trash-static.png").as_slice(),
            "image/png",
        ),
        "download-48.gif" => (
            include_bytes!("../../assets/icons/download-48.gif").as_slice(),
            "image/gif",
        ),
        "download-48-static.png" => (
            include_bytes!("../../assets/icons/download-48-static.png").as_slice(),
            "image/png",
        ),
        _ => {
            return Err(ApiError::NotFound("Icon not found"));
        }
    };
    Ok(([(header::CONTENT_TYPE, content_type)], bytes))
}

pub(super) fn validate_relative_upload_path(path: &str) -> Result<String, ApiError> {
    if path.is_empty() || path.len() > 1024 || path.starts_with('/') || path.contains('\\') {
        return Err(ApiError::BadRequest("Invalid relative upload path".into()));
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.iter().any(|component| {
        component.is_empty()
            || *component == "."
            || *component == ".."
            || component.chars().any(char::is_control)
    }) {
        return Err(ApiError::BadRequest("Invalid relative upload path".into()));
    }
    Ok(path.to_owned())
}

pub(super) fn validate_folder_name(name: &str) -> Result<String, ApiError> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest("Invalid folder name".into()));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn video_page_keeps_native_controls_and_escapes_file_name() {
        let response = video_page("<script>.mp4", "a/b").unwrap();
        let html = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let html = std::str::from_utf8(&html).unwrap();
        assert!(html.contains("<video controls"));
        assert!(html.contains("&lt;script&gt;.mp4"));
        assert!(html.contains("/files/a%2Fb/stream"));
    }
}
