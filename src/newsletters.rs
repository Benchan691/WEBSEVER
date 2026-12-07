use crate::{
    AppState, ReqCtx, db, mail, newsletter_normalizer::DEFAULT_SUBJECT, reviews, subscriptions,
    view,
};
use axum::{
    http::{Method, StatusCode, header::CONTENT_TYPE},
    response::{Html, IntoResponse, Response},
};
use serde_json::{Value, json};

pub(crate) use crate::newsletter_normalizer::normalize_with_email_settings;

pub(crate) fn validate_email_settings(input: &Value) -> Result<Option<Value>, &'static str> {
    if input.is_null() {
        return Ok(None);
    }
    let mut settings = input
        .as_object()
        .ok_or("Newsletter email settings must be an object or null.")?
        .clone();
    for (field, value) in &mut settings {
        if !matches!(field.as_str(), "subject" | "extra" | "footer") {
            return Err("Newsletter email settings contain an unknown field.");
        }
        let value_text = value
            .as_str()
            .ok_or("Newsletter email settings must contain text values.")?;
        if field == "subject" {
            let subject = value_text.trim();
            if subject.is_empty()
                || value_text.contains(['\r', '\n', '\u{0085}', '\u{2028}', '\u{2029}'])
                || subject.chars().count() > 180
            {
                return Err(
                    "Newsletter subject must be a nonempty single line of up to 180 characters.",
                );
            }
            *value = json!(subject);
        }
    }
    Ok((!settings.is_empty()).then_some(Value::Object(settings)))
}

pub(crate) fn email_preview_sample(source: &str) -> Value {
    if matches!(source, "bleepingcomputer" | "the_hacker_news") {
        return json!({
            "title": "Example Gateway security update",
            "severity": "Critical",
            "cve_ids": ["CVE-2026-12345"],
            "source": {"provider": source, "detail_url": "https://example.test/security-update"},
            "details": {
                "intro": "The vendor released a security update for Example Gateway.",
                "impact": ["The gateway can stop responding."],
                "systems_affected": ["Example Gateway 1.0"],
                "solutions": "Update to Example Gateway 1.1."
            }
        });
    }
    json!({
        "title": "Example security advisory",
        "severity": "High",
        "cve_ids": ["CVE-2026-12345"],
        "published_at": "2026-01-01T00:00:00Z",
        "source": {"provider": source},
        "details": {
            "description": "This is a sample advisory for the email preview.",
            "descriptions": [{"lang":"en","value":"This is a sample advisory for the email preview."}]
        },
    })
}

pub fn normalize(record: &Value, source: &str, config: &Value) -> Value {
    crate::newsletter_normalizer::normalize(record, source, config)
}
pub fn template_name(source: &str) -> &'static str {
    crate::newsletter_normalizer::template_name(source)
}
pub async fn template_config(state: &AppState) -> Value {
    let saved = db::find_one(
        &state.web,
        "newsletter_template_config",
        mongodb::bson::doc! {"_id":"newsletter_default"},
    )
    .await
    .ok()
    .flatten()
    .map(|v| db::bson_json(&v))
    .unwrap_or(json!({}));
    let mut common = saved["common"].as_object().cloned().unwrap_or_default();
    for (field, fallback) in [("subject", DEFAULT_SUBJECT), ("extra", ""), ("footer", "")] {
        if common.get(field).and_then(Value::as_str).is_none() {
            common.insert(field.to_owned(), json!(fallback));
        }
    }
    json!({"common":common,"sources":saved["sources"].as_object().cloned().unwrap_or_default()})
}

pub(crate) fn render_html(
    state: &AppState,
    source: &str,
    newsletter: &Value,
) -> Result<String, minijinja::Error> {
    let html = state
        .templates
        .get_template(template_name(source))?
        .render(json!({"newsletter":newsletter}))?;
    if html.trim().is_empty() {
        return Err(minijinja::Error::new(
            minijinja::ErrorKind::InvalidOperation,
            "Newsletter template rendered an empty email.",
        ));
    }
    Ok(html)
}

pub async fn preview(state: &AppState, source: &str, id: &str, config: Option<Value>) -> Response {
    let Some(document) = reviews::resolve(state, source, id).await else {
        return view::error(
            StatusCode::NOT_FOUND,
            "Newsletter source document not found.",
        );
    };
    let source = reviews::document_source(&document);
    let config = match config {
        Some(v) => v,
        None => template_config(state).await,
    };
    let newsletter = normalize(&db::news_json(&document), &source, &config);
    match render_html(state, &source, &newsletter) {
        Ok(html) => Html(html).into_response(),
        Err(error) => {
            tracing::error!(%source, %id, %error, "Unable to render newsletter preview");
            view::error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to render the newsletter preview.",
            )
        }
    }
}

pub(crate) async fn send_review_email(state: &AppState, ctx: &ReqCtx) -> Response {
    let is_json = ctx
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return view::error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Send email requests must use JSON.",
        );
    }
    let selection_id = ctx.json["selection_id"].as_str().unwrap_or("").trim();
    if selection_id.is_empty() {
        return view::error(StatusCode::BAD_REQUEST, "A review record is required.");
    }
    let recipients = match subscriptions::recipients(&ctx.json) {
        Ok(recipients) => recipients,
        Err(error) => return view::error(StatusCode::BAD_REQUEST, &error),
    };
    let copies = match subscriptions::copy_recipients(&ctx.json) {
        Ok(copies) => copies,
        Err(error) => return view::error(StatusCode::BAD_REQUEST, &error),
    };
    let Some(document) =
        reviews::resolve(state, &state.cfg.vulnerabilities_collection, selection_id).await
    else {
        return view::error(StatusCode::NOT_FOUND, "Selected document was not found.");
    };
    let source = reviews::document_source(&document);
    let config = template_config(state).await;
    let newsletter = normalize(&db::news_json(&document), &source, &config);
    let subject = newsletter["subject"]
        .as_str()
        .unwrap_or("Security newsletter");
    let html = match render_html(state, &source, &newsletter) {
        Ok(html) => html,
        Err(error) => {
            tracing::error!(%source, %selection_id, %error, "Unable to render review email");
            return view::error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to render the review email.",
            );
        }
    };
    if let Err(error) = mail::send_group(state, &recipients, &copies, subject, &html).await {
        tracing::error!(%source, %selection_id, %error, "Review email delivery failed");
        return view::error(
            StatusCode::BAD_GATEWAY,
            "Email delivery could not be confirmed.",
        );
    }
    tracing::info!(%source, %selection_id, user_id = ?ctx.user_id(), "Review email sent");
    view::json_response(StatusCode::OK, json!({"sent": true}))
}

pub async fn handle(state: &AppState, ctx: &ReqCtx) -> Option<Response> {
    if matches!(ctx.path.as_str(), "/en" | "/zh" | "/cn") && ctx.method == Method::GET {
        let name = format!("news_{}.html", &ctx.path[1..]);
        let file = state.cfg.root.join("templates/newsletters").join(name);
        return Some(match tokio::fs::read_to_string(file).await {
            Ok(body) => Html(body).into_response(),
            Err(_) => view::error(StatusCode::NOT_FOUND, "Not found"),
        });
    }
    if ctx.path == "/set-news" && ctx.method == Method::POST {
        let lang = ctx.field("lang").to_lowercase();
        if !matches!(lang.as_str(), "en" | "zh" | "cn") {
            return Some(view::error(StatusCode::BAD_REQUEST, "Invalid language"));
        }
        let relative = ctx.field("path");
        let base = state.cfg.newsletter_root.canonicalize().ok();
        let Some(base) = base else {
            return Some(view::error(StatusCode::NOT_FOUND, "File not found"));
        };
        let source = base
            .join(relative.trim_start_matches('/'))
            .canonicalize()
            .ok();
        let Some(source) = source else {
            return Some(view::error(StatusCode::NOT_FOUND, "File not found"));
        };
        if !source.starts_with(&base) || !source.is_file() {
            return Some(view::error(StatusCode::FORBIDDEN, "Invalid path"));
        }
        let destination = state
            .cfg
            .root
            .join("templates/newsletters")
            .join(format!("news_{lang}.html"));
        return Some(match tokio::fs::copy(source, destination).await {
            Ok(_) => view::json_response(StatusCode::OK, json!({"success":true})),
            Err(_) => view::error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to set newsletter",
            ),
        });
    }
    if let Some(rest) = ctx.path.strip_prefix("/generated-newsletters/") {
        if ctx.method == Method::GET {
            if let Some((source, tail)) = rest.split_once('/') {
                if let Some(id) = tail.strip_suffix("/preview") {
                    let decoded_source = urlencoding::decode(source)
                        .unwrap_or_else(|_| std::borrow::Cow::Borrowed(source));
                    let decoded =
                        urlencoding::decode(id).unwrap_or_else(|_| std::borrow::Cow::Borrowed(id));
                    return Some(preview(state, &decoded_source, &decoded, None).await);
                }
            }
        }
    }
    None
}
