use crate::{AppState, ReqCtx, view};
use axum::{
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::{env, sync::OnceLock, time::Duration};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    AlertOnly,
    Automatic,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mode: Mode,
    revision: u64,
    failure_threshold: u8,
}

#[derive(Deserialize, Serialize)]
struct Alert {
    at: String,
    message: String,
}

#[derive(Deserialize, Serialize)]
struct ControllerStatus {
    active_host: Option<String>,
    replication: String,
    last_check: Option<String>,
    isolation: String,
    alerts: Vec<Alert>,
    settings: Settings,
}

struct Controller {
    client: Client,
    url: Url,
}

impl Controller {
    fn load() -> Option<Self> {
        let url = https_origin(&env::var("PILOT_FAILOVER_URL").ok()?)?;
        let mut client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5));
        if let Some(path) = env::var_os("PILOT_FAILOVER_CA_FILE") {
            let pem = std::fs::read(path).ok()?;
            let ca = reqwest::Certificate::from_pem(&pem).ok()?;
            client = client
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca);
        }
        Some(Self {
            client: client.build().ok()?,
            url,
        })
    }
}

fn https_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

pub(super) fn enabled() -> bool {
    env::var("PILOT_FAILOVER_URL").is_ok_and(|url| !url.trim().is_empty())
}

pub(super) fn allows_policy_write(headers: &HeaderMap, configured_origin: &str) -> bool {
    let Some(url) = https_origin(configured_origin) else {
        return false;
    };
    headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        == Some(url.origin().ascii_serialization().as_str())
}

fn validated_settings(body: &[u8]) -> Option<Settings> {
    if body.len() > 4096 {
        return None;
    }
    let settings = serde_json::from_slice::<Settings>(body).ok()?;
    (2..=10)
        .contains(&settings.failure_threshold)
        .then_some(settings)
}

async fn controller_request(settings: Option<Settings>) -> Result<Response, ()> {
    static CONTROLLER: OnceLock<Option<Controller>> = OnceLock::new();
    let controller = CONTROLLER
        .get_or_init(Controller::load)
        .as_ref()
        .ok_or(())?;
    let token_path = env::var_os("PILOT_FAILOVER_TOKEN_FILE").ok_or(())?;
    let token = tokio::fs::read_to_string(token_path)
        .await
        .map_err(|_| ())?;
    let token = token.trim();
    if token.is_empty() {
        return Err(());
    }
    let updating = settings.is_some();
    let request = match settings {
        Some(settings) => controller
            .client
            .put(controller.url.join("v1/settings").map_err(|_| ())?)
            .json(&settings),
        None => controller
            .client
            .get(controller.url.join("v1/status").map_err(|_| ())?),
    };
    let mut upstream = request.bearer_auth(token).send().await.map_err(|_| ())?;
    match upstream.status() {
        StatusCode::OK => {}
        StatusCode::CONFLICT if updating => {
            return Ok(view::error(
                StatusCode::CONFLICT,
                "The policy changed. Refresh before saving again.",
            ));
        }
        StatusCode::BAD_REQUEST if updating => {
            return Ok(view::error(
                StatusCode::BAD_REQUEST,
                "The standby rejected the failover policy.",
            ));
        }
        _ => return Err(()),
    }
    const STATUS_LIMIT: usize = 128 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = upstream.chunk().await.map_err(|_| ())? {
        if chunk.len() > STATUS_LIMIT - body.len() {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    let status = serde_json::from_slice::<ControllerStatus>(&body).map_err(|_| ())?;
    Ok(axum::Json(status).into_response())
}

pub(super) async fn handle(state: &AppState, ctx: &ReqCtx) -> Response {
    if !enabled() {
        return view::error(
            StatusCode::NOT_FOUND,
            "Failover is unavailable for this portal.",
        );
    }
    if !ctx.is_top_admin(state) {
        return view::error(StatusCode::FORBIDDEN, "Administrator access required.");
    }
    let settings = match ctx.method {
        Method::GET => None,
        Method::PUT => {
            let origin = env::var("PILOT_FAILOVER_PORTAL_ORIGIN").unwrap_or_default();
            if !allows_policy_write(&ctx.headers, &origin) {
                return view::error(StatusCode::FORBIDDEN, "Request origin is not allowed.");
            }
            let media_type = ctx
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .map(str::trim);
            if !media_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
                return view::error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Send the policy as JSON.",
                );
            }
            let Some(settings) = validated_settings(&ctx.body) else {
                return view::error(
                    StatusCode::BAD_REQUEST,
                    "Choose a failover mode and a threshold from 2 to 10.",
                );
            };
            Some(settings)
        }
        _ => return view::error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
    };
    let mut response = controller_request(settings).await.unwrap_or_else(|_| {
        view::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Unable to reach the standby controller.",
        )
    });
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn operations_only_renders_failover_controls_when_enabled() {
        let templates = view::environment(Path::new(env!("CARGO_MANIFEST_DIR")));
        let operations = templates.get_template("operations/index.html").unwrap();
        for enabled in [false, true] {
            let html = operations
                .render(json!({
                    "locale": "en",
                    "current_user": {"username":"admin","role":"admin","auth_source":"local"},
                    "is_admin": true,
                    "is_top_admin": true,
                    "request": {"path":"/operations","blueprint":"operations"},
                    "config": {"ACCOUNT_HUB_ENABLED":false},
                    "failover_enabled": enabled
                }))
                .unwrap();
            assert_eq!(html.contains("id=\"failover-tab\""), enabled);
            assert_eq!(
                html.contains("data-url=\"/api/operations/failover\""),
                enabled
            );
        }
    }

    #[test]
    fn policy_updates_require_the_configured_https_origin() {
        let mut headers = HeaderMap::new();
        let origin = "https://pilot.example.test";
        assert!(!allows_policy_write(&headers, origin));
        for other in [
            "https://else.example.test",
            "http://pilot.example.test",
            "https://pilot.example.test:8443",
            "null",
        ] {
            headers.insert(header::ORIGIN, HeaderValue::from_static(other));
            assert!(!allows_policy_write(&headers, origin));
        }
        headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
        assert!(allows_policy_write(&headers, origin));
        assert!(!allows_policy_write(&headers, ""));
    }

    #[test]
    fn policy_settings_are_bounded_and_have_no_force_option() {
        assert!(
            validated_settings(br#"{"mode":"automatic","revision":0,"failure_threshold":3}"#)
                .is_some()
        );
        for body in [
            br#"{"mode":"automatic","revision":0,"failure_threshold":1}"#.as_slice(),
            br#"{"mode":"alert_only","revision":0,"failure_threshold":11}"#,
            br#"{"mode":"automatic","revision":0,"failure_threshold":3,"force":true}"#,
            br#"{"mode":"other","revision":0,"failure_threshold":3}"#,
        ] {
            assert!(validated_settings(body).is_none());
        }
    }
}
