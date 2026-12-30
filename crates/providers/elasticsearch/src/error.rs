//! Maps Elasticsearch and transport failures onto [`CoreError`].

use std::error::Error as _;

use kestrel_core::CoreError;
use kestrel_provider_http::reqwest::{self, StatusCode};
use kestrel_provider_http::{map_reqwest_error, map_status_error};
use serde_json::Value;

use crate::target::Credentials;

/// Maps a failure to send a request or to read its response.
///
/// A rejected certificate gets its own message, because the transport error hides that cause.
pub fn map_transport_error(error: reqwest::Error) -> CoreError {
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if text.contains("invalid peer certificate") {
            return CoreError::Connection(format!(
                "the server certificate is not trusted ({text}); add its certificate authority to \
                 this computer, or choose TLS mode Require to connect without checking it"
            ));
        }
        source = cause.source();
    }
    map_reqwest_error(error)
}

/// Maps an unsuccessful response, using the reason that Elasticsearch gives.
pub fn map_response_error(status: StatusCode, body: &str, credentials: &Credentials) -> CoreError {
    if status.is_redirection() {
        return CoreError::Provider(format!(
            "the server answered with a redirect (HTTP {}), which Kestrel does not follow; enter \
             the final URL",
            status.as_u16()
        ));
    }
    let Some(reason) = reason(body) else {
        return map_status_error(status, &credentials.redact(body));
    };
    let reason = credentials.redact(&reason);
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => CoreError::Auth(reason),
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND => CoreError::Query(reason),
        _ => CoreError::Provider(format!("HTTP {}: {reason}", status.as_u16())),
    }
}

/// Reports a response that is not what `expected` promises.
///
/// Only the position is given: serde's own message quotes values from the response.
pub fn unexpected_response(expected: &str, error: &serde_json::Error) -> CoreError {
    CoreError::Provider(format!(
        "unexpected {expected} response at line {} column {}",
        error.line(),
        error.column()
    ))
}

/// Whether the server knows the user but does not let them see cluster information.
pub fn is_missing_privilege(status: StatusCode, body: &str) -> bool {
    status == StatusCode::FORBIDDEN
        && serde_json::from_str::<Value>(body)
            .is_ok_and(|body| body["error"]["type"] == "security_exception")
}

/// The most specific reason in an Elasticsearch error body.
///
/// A failed search says only "all shards failed" at the top; its root cause explains why.
fn reason(body: &str) -> Option<String> {
    let body: Value = serde_json::from_str(body).ok()?;
    let error = &body["error"];
    error["root_cause"][0]["reason"]
        .as_str()
        .or_else(|| error["reason"].as_str())
        .or_else(|| error.as_str())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_cause_is_reported_instead_of_the_summary() {
        let body = r#"{"error":{"root_cause":[{"type":"query_shard_exception",
            "reason":"No mapping found for [when]"}],"reason":"all shards failed"},"status":400}"#;
        let error = map_response_error(StatusCode::BAD_REQUEST, body, &Credentials::NONE);
        assert!(
            matches!(&error, CoreError::Query(reason) if reason == "No mapping found for [when]"),
            "{error:?}"
        );
    }

    #[test]
    fn sign_in_failures_are_authentication_errors() {
        let body = r#"{"error":{"reason":"unable to authenticate user"},"status":401}"#;
        assert!(matches!(
            map_response_error(StatusCode::UNAUTHORIZED, body, &Credentials::NONE),
            CoreError::Auth(_)
        ));
    }

    #[test]
    fn a_proxy_page_keeps_the_http_status() {
        let error = map_response_error(
            StatusCode::BAD_GATEWAY,
            "<html>Bad gateway</html>",
            &Credentials::NONE,
        );
        assert!(error.to_string().contains("HTTP 502"), "{error}");
        assert!(!is_missing_privilege(
            StatusCode::FORBIDDEN,
            "<html>no</html>"
        ));
    }
}
