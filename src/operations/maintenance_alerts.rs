use super::failover::allows_policy_write;
use crate::{AppState, ReqCtx, auth, view};
use axum::{
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
};
use mongodb::{
    bson::doc,
    error::{Error, ErrorKind, WriteFailure},
    options::{Acknowledgment, CollectionOptions, ReadConcern, ReturnDocument, WriteConcern},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, to_value};
use std::{collections::HashSet, time::Duration};

const COLLECTION: &str = "maintenance_alert_settings";
const SETTINGS_ID: &str = "settings";
const MAX_RECIPIENTS: usize = 50;
const MAX_REVISION: i64 = (1 << 53) - 2;

#[derive(Default, Deserialize, Serialize)]
struct Settings {
    enabled: bool,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    revision: i64,
}

pub(super) fn enabled(state: &AppState) -> bool {
    (state.cfg.web_database == "web_zimbra_test" || state.cfg.production_ha())
        && matches!(
            state.cfg.value(
                "PILOT_MAINTENANCE_ALERTS",
                "/pilot/maintenance_alerts",
                json!(false),
            ),
            serde_json::Value::Bool(true)
        )
}

fn validate(body: &[u8]) -> Result<Settings, &'static str> {
    if body.len() > 20 * 1024 {
        return Err("Alert settings are too large.");
    }
    let mut settings: Settings =
        serde_json::from_slice(body).map_err(|_| "Enter valid alert settings.")?;
    if !(0..=MAX_REVISION).contains(&settings.revision) {
        return Err("Reload the alert settings before saving.");
    }
    if settings.enabled && settings.to.is_empty() {
        return Err("Add at least one To address to enable alerts.");
    }
    if settings.to.len() + settings.cc.len() + settings.bcc.len() > MAX_RECIPIENTS {
        return Err("Enter no more than 50 recipients across To, CC, and BCC.");
    }
    let mut seen = HashSet::new();
    for address in settings
        .to
        .iter_mut()
        .chain(&mut settings.cc)
        .chain(&mut settings.bcc)
    {
        if address.contains(char::is_control) {
            return Err("Enter one email address per line or separate addresses with commas.");
        }
        *address = address.trim().to_owned();
        if !address.is_ascii()
            || !auth::valid_email(address)
            || address.parse::<lettre::Address>().is_err()
        {
            return Err("Enter valid email addresses in To, CC, and BCC.");
        }
        if !seen.insert(address.to_ascii_lowercase()) {
            return Err("Use each email address only once across To, CC, and BCC.");
        }
    }
    Ok(settings)
}

fn collision(error: &Error) -> bool {
    match error.kind.as_ref() {
        ErrorKind::Command(error) => error.code == 11000,
        ErrorKind::Write(WriteFailure::WriteError(error)) => error.code == 11000,
        _ => false,
    }
}

fn options() -> CollectionOptions {
    CollectionOptions::builder()
        .read_concern(ReadConcern::majority())
        .write_concern(
            WriteConcern::builder()
                .w(Acknowledgment::Majority)
                .journal(true)
                .w_timeout(Duration::from_secs(5))
                .build(),
        )
        .build()
}

fn result(settings: Settings) -> Response {
    view::json_response(
        StatusCode::OK,
        to_value(settings).expect("serializable settings"),
    )
}

async fn process(state: &AppState, ctx: &ReqCtx) -> Response {
    if !enabled(state) {
        return view::error(
            StatusCode::NOT_FOUND,
            "Maintenance alerts are unavailable for this portal.",
        );
    }
    if !ctx.is_top_admin(state) {
        return view::error(StatusCode::FORBIDDEN, "Administrator access required.");
    }
    let collection = state
        .web
        .collection_with_options::<Settings>(COLLECTION, options());
    let operation_failed = || {
        view::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Unable to access maintenance alert settings.",
        )
    };
    match ctx.method {
        Method::GET => match collection.find_one(doc! {"_id": SETTINGS_ID}).await {
            Ok(settings) => result(settings.unwrap_or_default()),
            Err(_) => operation_failed(),
        },
        Method::PUT => {
            let origins = state.cfg.value(
                "PILOT_ALERT_PORTAL_ORIGINS",
                "/pilot/alert_portal_origins",
                json!(""),
            );
            if !origins
                .as_str()
                .unwrap_or_default()
                .split(',')
                .any(|origin| allows_policy_write(&ctx.headers, origin.trim()))
            {
                return view::error(StatusCode::FORBIDDEN, "Request origin is not allowed.");
            }
            let json = ctx
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
            if !json {
                return view::error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Send alert settings as JSON.",
                );
            }
            let settings = match validate(&ctx.body) {
                Ok(settings) => settings,
                Err(error) => return view::error(StatusCode::BAD_REQUEST, error),
            };
            let saved = collection
                .find_one_and_update(
                    doc! {"_id": SETTINGS_ID, "revision": settings.revision},
                    doc! {"$set": {
                        "enabled": settings.enabled,
                        "to": settings.to,
                        "cc": settings.cc,
                        "bcc": settings.bcc,
                    }, "$inc": {"revision": 1_i64}},
                )
                .upsert(settings.revision == 0)
                .return_document(ReturnDocument::After)
                .await;
            let stale = || {
                view::error(
                    StatusCode::CONFLICT,
                    "Alert settings changed. Refresh before saving again.",
                )
            };
            match saved {
                Ok(Some(settings)) => result(settings),
                Ok(None) => stale(),
                Err(error) if collision(&error) => stale(),
                Err(_) => operation_failed(),
            }
        }
        _ => view::error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
    }
}

pub(super) async fn handle(state: &AppState, ctx: &ReqCtx) -> Response {
    let mut response = process(state, ctx).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_requires_to_and_rejects_unsafe_recipient_lists() {
        let input =
            json!({"enabled":true,"to":["person@example.test"],"cc":[],"bcc":[],"revision":0});
        let parse = |value: &serde_json::Value| validate(&serde_json::to_vec(value).unwrap());
        assert!(parse(&input).is_ok());
        let mut check = input.clone();
        check["bcc"] = json!(["PERSON@example.test"]);
        assert!(parse(&check).is_err());
        check["bcc"] = json!(["person@example.test\r\nCc: other@example.test"]);
        assert!(parse(&check).is_err());
        check["bcc"] = json!([]);
        check["to"] = json!([]);
        assert!(parse(&check).is_err());
        check["enabled"] = json!(false);
        assert!(parse(&check).is_ok());
    }

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn saves_alert_recipients_only_for_a_top_admin_with_the_current_revision() {
        use crate::reviews::search_tests::{report_request, test_state};
        use axum::body::to_bytes;

        let mut state = test_state().await;
        const PATH: &str = "/api/operations/maintenance-alerts";
        const ORIGIN: &str = "https://pilot.example.test";
        assert_eq!(
            handle(
                &state,
                &report_request(&state, Method::GET, PATH, json!(null))
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        state.cfg.web_database = "web_zimbra_test".into();
        state.cfg.file = json!({"pilot":{"maintenance_alerts":true,"alert_portal_origins":ORIGIN}});
        let mut request = report_request(&state, Method::GET, PATH, json!(null));
        request.user =
            Some(doc! {"auth_source":"local","role":"admin","username":"ordinary_admin"});
        assert_eq!(
            handle(&state, &request).await.status(),
            StatusCode::FORBIDDEN
        );
        let enabled = json!({"enabled":true,"to":["a@example.test"],"cc":["b@example.test"],"bcc":["c@example.test"],"revision":0});
        let mut request = report_request(&state, Method::PUT, PATH, enabled.clone());
        request.body = serde_json::to_vec(&enabled).unwrap();
        request.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert_eq!(
            handle(&state, &request).await.status(),
            StatusCode::FORBIDDEN
        );
        request
            .headers
            .insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
        let saved = handle(&state, &request).await;
        assert_eq!(saved.status(), StatusCode::OK);
        assert_eq!(saved.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            handle(&state, &request).await.status(),
            StatusCode::CONFLICT
        );
        let body = to_bytes(
            handle(
                &state,
                &report_request(&state, Method::GET, PATH, json!(null)),
            )
            .await
            .into_body(),
            4096,
        )
        .await
        .unwrap();
        let mut expected = enabled;
        expected["revision"] = json!(1);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            expected
        );
        state.web.drop().await.unwrap();
    }
}
