use axum::http::{HeaderMap, HeaderValue, header};
use error::{ApiError, ApiResult};

#[allow(
    dead_code,
    reason = "Reusable administration policies for RFS2 GUI integration"
)]
pub(crate) mod admin;
#[allow(
    dead_code,
    reason = "Reusable browser error rendering for RFS2 GUI integration"
)]
pub(crate) mod error;
#[allow(dead_code, reason = "Reusable GUI rendering and input validation")]
pub(crate) mod gui;

pub(crate) fn guess_mime(filename: &str) -> String {
    mime_guess::from_path(filename)
        .first_or_octet_stream()
        .to_string()
}

pub(crate) fn parse_single_range(
    range: Option<&str>,
    file_size: u64,
) -> Result<Option<(u64, u64)>, ()> {
    let Some(range) = range else {
        return Ok(None);
    };
    if file_size == 0 || !range.starts_with("bytes=") {
        return Err(());
    }
    let value = &range[6..];
    if value.contains(',') {
        return Err(());
    }
    let (start, end) = value.split_once('-').ok_or(())?;
    if start.is_empty() {
        let suffix: u64 = end.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        return Ok(Some((file_size.saturating_sub(suffix), file_size - 1)));
    }
    let start: u64 = start.parse().map_err(|_| ())?;
    if start >= file_size {
        return Err(());
    }
    let end = if end.is_empty() {
        file_size - 1
    } else {
        end.parse::<u64>().map_err(|_| ())?.min(file_size - 1)
    };
    if start > end {
        return Err(());
    }
    Ok(Some((start, end)))
}

pub(crate) fn inline_safe(mime: &str, filename: &str) -> bool {
    matches!(
        mime,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "image/svg+xml"
            | "application/pdf"
    ) || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || is_text_preview(filename, mime)
}

fn is_text_preview(filename: &str, mime: &str) -> bool {
    let name = filename.to_ascii_lowercase();
    matches!(
        name.rsplit('.').next(),
        Some(
            "txt"
                | "md"
                | "markdown"
                | "text"
                | "log"
                | "csv"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "toml"
                | "ini"
                | "conf"
        )
    ) && matches!(
        mime,
        "text/plain"
            | "text/markdown"
            | "text/csv"
            | "application/json"
            | "application/xml"
            | "text/xml"
            | "application/octet-stream"
    )
}

pub(crate) fn secure_file_headers(
    mime: &str,
    filename: &str,
    inline: bool,
) -> ApiResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime)
            .map_err(|error| ApiError::internal("Build content type header", error))?,
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let disposition = if inline { "inline" } else { "attachment" };
    let encoded_name = percent_encode_filename(filename);
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("{disposition}; filename=\"download\"; filename*=UTF-8''{encoded_name}")
            .parse()
            .map_err(|error| ApiError::internal("Build content disposition header", error))?,
    );
    if inline && mime == "image/svg+xml" {
        headers.insert(
            "content-security-policy",
            HeaderValue::from_static("sandbox"),
        );
    }
    Ok(headers)
}

fn percent_encode_filename(filename: &str) -> String {
    filename
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
                format!("{}", byte as char)
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_open_and_suffix_ranges() {
        assert_eq!(parse_single_range(Some("bytes=2-4"), 10), Ok(Some((2, 4))));
        assert_eq!(parse_single_range(Some("bytes=2-"), 10), Ok(Some((2, 9))));
        assert_eq!(parse_single_range(Some("bytes=-3"), 10), Ok(Some((7, 9))));
        assert!(parse_single_range(Some("bytes=10-"), 10).is_err());
    }

    #[test]
    fn encodes_filename_without_header_injection() {
        let headers = secure_file_headers("text/plain", "foo\r\nbar.txt", false).unwrap();
        let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(!disposition.contains('\r'));
        assert!(!disposition.contains('\n'));
        assert!(disposition.contains("%0D%0A"));
    }
}
