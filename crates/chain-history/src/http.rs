//! Bounded HTTP for indexers: size limits, `Retry-After`, at most two short in-line retries, and error texts that
//! never contain the request URL (it may carry an API key).

use std::time::Duration;

use crate::HistoryError;

const MAX_INLINE_WAIT_SECS: u64 = 3;
const MAX_RETRIES: u32 = 2;
const DEFAULT_RETRY_AFTER_SECS: u64 = 5;

pub(crate) fn client() -> Result<reqwest::Client, HistoryError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(2))
        .user_agent("wallet-history/1")
        .build()
        .map_err(|e| HistoryError::Service(e.without_url().to_string()))
}

pub(crate) fn check_base_url(url: &str) -> Result<String, HistoryError> {
    let url = url.trim().trim_end_matches('/').to_owned();
    let local = ["http://127.0.0.1", "http://localhost", "http://10.0.2.2"]
        .iter()
        .any(|p| url.starts_with(p));
    if !(url.starts_with("https://") || local) {
        return Err(HistoryError::Service(
            "the history service URL must use https".to_owned(),
        ));
    }
    Ok(url)
}

/// `Retry-After` in seconds; Blockscout instead reports the milliseconds until its window resets.
fn wait_secs(headers: &reqwest::header::HeaderMap) -> u64 {
    let number = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
    };
    number("retry-after")
        .or_else(|| number("x-ratelimit-reset").map(|ms| ms.div_ceil(1000)))
        .unwrap_or(DEFAULT_RETRY_AFTER_SECS)
        .clamp(1, 3600)
}

/// Send a request built by `make`, retrying only a limit or overload, and return status and body.
pub(crate) async fn send(
    make: impl Fn() -> reqwest::RequestBuilder,
    max_body: usize,
) -> Result<(u16, Vec<u8>), HistoryError> {
    let mut attempt = 0;
    loop {
        let mut response = make().send().await.map_err(|e| {
            let what = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "could not be reached"
            } else {
                "request failed"
            };
            HistoryError::Service(format!("{what}: {}", e.without_url()))
        })?;
        let status = response.status().as_u16();
        if matches!(status, 429 | 503 | 529) {
            let wait = wait_secs(response.headers());
            if attempt < MAX_RETRIES && wait <= MAX_INLINE_WAIT_SECS {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(
                    wait * 1000 + u64::from(attempt) * 150,
                ))
                .await;
                continue;
            }
            return Err(HistoryError::RateLimited {
                retry_after_secs: wait,
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| HistoryError::Service(format!("answer cut off: {}", e.without_url())))?
        {
            if body.len() + chunk.len() > max_body {
                return Err(HistoryError::Service("answer is too large".to_owned()));
            }
            body.extend_from_slice(&chunk);
        }
        return Ok((status, body));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_comes_from_retry_after_or_the_reset_header() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(wait_secs(&headers), DEFAULT_RETRY_AFTER_SECS);
        headers.insert("x-ratelimit-reset", "620541".parse().unwrap());
        assert_eq!(wait_secs(&headers), 621);
        headers.insert("retry-after", "10".parse().unwrap());
        assert_eq!(wait_secs(&headers), 10);
    }

    #[test]
    fn only_https_or_the_device_loopback_is_accepted() {
        assert_eq!(
            check_base_url("https://a.example/api/").unwrap(),
            "https://a.example/api"
        );
        assert!(check_base_url("http://127.0.0.1:4000/api").is_ok());
        assert!(check_base_url("http://a.example/api").is_err());
        assert!(check_base_url("file:///etc/passwd").is_err());
    }
}
