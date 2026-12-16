use crate::{
    AppState, auth, db, mail, newsletter_statistics, newsletters, reports,
    subscriptions::{self, NEWSLETTER_UPDATES_ENABLED_AT, NewsletterChange, NewsletterMatch},
};
use chrono::TimeZone;
use mongodb::bson::{self, Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};
use std::ops::AsyncFnMut;
use tokio::time::{Duration, interval};

mod combined_newsletters;
pub(crate) mod lease;

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}
fn recipients(value: &Value) -> Vec<String> {
    value["emails"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}
fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
fn text_hash(value: &Value) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.to_string().hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

fn bson_time(value: &mongodb::bson::Bson) -> Option<chrono::DateTime<chrono::Utc>> {
    match value {
        mongodb::bson::Bson::DateTime(dt) => chrono::Utc
            .timestamp_millis_opt(dt.timestamp_millis())
            .single(),
        mongodb::bson::Bson::String(s) => chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc)),
        _ => None,
    }
}
fn next_cron(profile: &Value, now: chrono::DateTime<chrono::Utc>) -> Option<bson::DateTime> {
    let expression = crate::cron_schedule::expression(profile);
    match crate::cron_schedule::next_after(&expression, now) {
        Ok(next) => Some(bson::DateTime::from_millis(next.timestamp_millis())),
        Err(error) => {
            tracing::error!(cron_expression = %expression, %error, "Invalid scheduled report cron expression");
            None
        }
    }
}
async fn heartbeat(state: &AppState) {
    let _=db::collection(&state.web,"scheduler_health").update_one(doc!{"_id":"email_scheduler"},doc!{"$set":{"last_tick_at":bson::DateTime::now(),"hostname":std::env::var("HOSTNAME").unwrap_or_default(),"pid":std::process::id() as i64,"updated_at":bson::DateTime::now()}}).upsert(true).await;
}

async fn newsletter_failure(state: &AppState, id: ObjectId, error: &str) {
    tracing::error!(subscription_id = %id, error, "Newsletter delivery failed");
    let now = bson::DateTime::now();
    let _ = db::collection(&state.web, "sub_account")
        .update_one(
            doc! {"_id":id},
            doc! {"$set":{
                "newsletter_profile.last_error":error,
                "newsletter_profile.last_error_at":now,
            }},
        )
        .await;
    let _ = db::collection(&state.web, "scheduler_health")
        .update_one(
            doc! {"_id":"email_scheduler"},
            doc! {"$set":{
                "newsletter.last_error":error,
                "newsletter.last_error_at":now,
                "newsletter.subscription_id":id,
            }},
        )
        .upsert(true)
        .await;
}

async fn newsletter_success(
    state: &AppState,
    snapshot: Document,
    cursor: &str,
    publication_cutoff: bson::DateTime,
    delivered: bool,
) {
    let now = bson::DateTime::now();
    let mut set = doc! {"newsletter_profile.delivery_cursor":cursor};
    if let Ok(cutoff) = publication_cutoff.try_to_rfc3339_string() {
        set.insert("newsletter_profile.cve_delivery_cutoff", cutoff);
    }
    if delivered {
        set.insert("newsletter_profile.last_success_at", now);
    }
    let _ = db::collection(&state.web, "sub_account")
        .update_one(
            snapshot,
            doc! {
                "$set":set,
                "$unset":{
                    "newsletter_profile.last_error":"",
                    "newsletter_profile.last_error_at":"",
                }
            },
        )
        .await;
    if delivered {
        let _ = db::collection(&state.web, "scheduler_health")
            .update_one(
                doc! {"_id":"email_scheduler"},
                doc! {
                    "$set":{"newsletter.last_success_at":now},
                    "$unset":{
                        "newsletter.last_error":"",
                        "newsletter.last_error_at":"",
                        "newsletter.subscription_id":"",
                    }
                },
            )
            .upsert(true)
            .await;
    }
}
async fn manager_paused(state: &AppState, sub: &Document) -> bool {
    let Ok(id) = sub.get_object_id("managed_by_user_id") else {
        return false;
    };
    let manager = db::find_one(&state.web, &state.cfg.account_collection, doc! {"_id":id})
        .await
        .ok()
        .flatten();
    manager.is_some_and(|u| {
        db::bool_field(&u, "disabled")
            && db::bool_field(&u, "pause_managed_subscriptions_when_disabled")
    })
}
async fn scheduled_report(state: &AppState, sub: &Document) {
    let id = match sub.get_object_id("_id") {
        Ok(v) => v,
        Err(_) => return,
    };
    let value = db::bson_json(sub);
    let profile = &value["report_profile"];
    if profile["enabled"] != true || profile["schedule_enabled"] != true {
        return;
    }
    let now = chrono::Utc::now();
    let scheduled = sub
        .get_document("report_profile")
        .ok()
        .and_then(|v| v.get("next_run_at"));
    let next = scheduled.and_then(bson_time);
    if next.is_none() {
        let Some(next) = next_cron(profile, now) else {
            return;
        };
        let _ = db::collection(&state.web, "sub_account")
            .update_one(
                doc! {"_id":id},
                doc! {"$set":{"report_profile.next_run_at":next}},
            )
            .await;
        return;
    }
    if next.is_some_and(|v| v > now) {
        return;
    }
    let Some(next) = next_cron(profile, now) else {
        return;
    };
    let due = doc! {"_id":id,"report_profile.enabled":true,"report_profile.schedule_enabled":true,
    "report_profile.next_run_at":scheduled.cloned()};
    let schedule =
        doc! {"report_profile.next_run_at":next,"report_profile.last_run_at":bson::DateTime::now()};
    let production_ha = state.cfg.production_ha();
    if !production_ha
        && !db::collection(&state.web, "sub_account")
            .update_one(due.clone(), doc! {"$set": &schedule})
            .await
            .is_ok_and(|update| update.modified_count == 1)
    {
        return;
    }
    let mode = profile["generation_mode"].as_str().unwrap_or("template");
    let matches = match subscriptions::match_profile(
        state,
        profile,
        reports::REPORT_RECORD_LIMIT as i64,
    )
    .await
    {
        Ok(matches) => matches,
        Err(error) => {
            tracing::error!(%error, subscription_id = %id, "Unable to match scheduled report records");
            return;
        }
    };
    let count = matches.len();
    if !production_ha && count == 0 {
        let _ = db::collection(&state.web, "sub_account")
            .update_one(
                doc! {"_id":id},
                doc! {"$set":{"report_profile.last_match_count":0}},
            )
            .await;
        return;
    }
    let mut job = doc! {
        "generation_mode": mode, "status": "queued", "input_source": "review_selections",
        "search_prompt": text(profile, "search_prompt"),
    };
    if let Ok(owner) = sub.get_object_id("managed_by_user_id") {
        job.insert("managed_by_user_id", owner);
    }
    let inputs = matches
        .iter()
        .map(|item| {
            doc! {
                "source_collection": item["source_collection"].as_str().unwrap_or(""),
                "selection_id": item["selection_id"].as_str().unwrap_or(""),
            }
        })
        .collect();
    if production_ha {
        job.insert("scheduled_delivery_subscription", id);
        if let Err(error) = reports::queue_scheduled_job(state, due, schedule, job, inputs).await {
            tracing::error!(%error, subscription_id = %id, "Unable to queue scheduled report");
        }
        return;
    }
    let job_id = match reports::create_job(state, job, inputs, "Scheduled report queued.").await {
        Ok(job_id) => job_id,
        Err(error) => {
            tracing::error!(%error, subscription_id = %id, "Unable to create scheduled report job");
            return;
        }
    };
    let _=db::collection(&state.web,"sub_account").update_one(doc!{"_id":id},doc!{"$set":{"report_profile.last_job_id":job_id.to_hex(),"report_profile.last_match_count":count as i64}}).await;
    let state = state.clone();
    let sub = sub.clone();
    tokio::spawn(async move {
        if reports::run(state.clone(), job_id).await {
            send_completed_report(&state, job_id, &sub).await;
        }
    });
}

fn legacy_report_email(report: &Value, title: &str) -> String {
    let mut html = format!("<html><body><h1>{}</h1>", html_escape(title));
    if let Some(items) = report["highlights"].as_array() {
        for item in items {
            html.push_str(&format!(
                "<h2>{}</h2><p>{}</p>",
                html_escape(item["title"].as_str().unwrap_or("")),
                html_escape(item["summary"].as_str().unwrap_or(""))
            ));
        }
    }
    if let Some(items) = report
        .pointer("/vulnerability_detail_table/rows")
        .and_then(Value::as_array)
    {
        for item in items {
            let heading = item["title"]
                .as_str()
                .filter(|title| !title.is_empty())
                .or_else(|| item["cve_id"].as_str())
                .unwrap_or("");
            html.push_str(&format!("<h2>{}</h2>", html_escape(heading)));
            if let Some(ids) = item["cve_ids"].as_array() {
                let ids = ids.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                if !ids.is_empty() && ids.as_slice() != [heading] {
                    html.push_str(&format!("<p>CVEs: {}</p>", html_escape(&ids.join(", "))));
                }
            }
            html.push_str(&format!(
                "<p>{}</p>",
                html_escape(item["what_happened"].as_str().unwrap_or(""))
            ));
        }
    }
    html.push_str("</body></html>");
    html
}

async fn deliver_completed_report<F, Fut>(
    templates: &minijinja::Environment<'_>,
    job: &Document,
    send: F,
) -> Result<bool, String>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    if job.get_str("status") != Ok("completed") {
        return Ok(false);
    }
    let report = job
        .get_document("report")
        .ok()
        .filter(|report| !report.is_empty())
        .map(db::bson_json)
        .ok_or("Completed report has no saved content.")?;
    let title = report["title"]
        .as_str()
        .unwrap_or("Cybersecurity Report")
        .to_owned();
    let html = if reports::is_grouped_report(&report) {
        let language = job.get_str("effective_report_language").unwrap_or("en");
        reports::render_grouped_report(templates, &report, language)
            .map_err(|error| error.to_string())?
    } else {
        legacy_report_email(&report, &title)
    };
    send(title, html).await?;
    Ok(true)
}

async fn pending_report_deliveries(state: &AppState) {
    let jobs = db::find_sorted(
        &state.web,
        "report_jobs",
        doc! {
            "status": "completed", "scheduled_delivery_subscription": {"$type": "objectId"},
            "delivery_status": {"$exists": false},
        },
        doc! {"completed_at": 1, "_id": 1},
        100,
    )
    .await;
    let jobs = match jobs {
        Ok(jobs) => jobs,
        Err(error) => {
            tracing::error!(%error, "Unable to find scheduled report deliveries");
            return;
        }
    };
    for job in jobs {
        let (Ok(id), Ok(subscription_id)) = (
            job.get_object_id("_id"),
            job.get_object_id("scheduled_delivery_subscription"),
        ) else {
            continue;
        };
        let sub = doc! {"_id": subscription_id};
        send_completed_report(state, id, &sub).await;
    }
}

async fn save_report_delivery(state: &AppState, id: ObjectId, status: &str, error: &str) {
    if let Err(error) = db::collection(&state.web, "report_jobs")
        .update_one(
            doc! {"_id":id},
            doc! {"$set":{"delivery_status":status,"delivery_error":error}},
        )
        .await
    {
        tracing::error!(%id, %error, "Unable to save report delivery status");
    }
}

async fn send_completed_report(state: &AppState, id: ObjectId, sub: &Document) {
    let job = match db::find_one(&state.web, "report_jobs", doc! {"_id":id}).await {
        Ok(Some(job)) => job,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%id, %error, "Unable to load completed report for delivery");
            return;
        }
    };
    let Ok(subscription_id) = sub.get_object_id("_id") else {
        return;
    };
    let _account_changes = auth::ACCOUNT_CHANGES.read().await;
    let latest = match db::collection(&state.web, "sub_account")
        .find_one(doc! {"_id":subscription_id, "report_profile.enabled":true, "report_profile.schedule_enabled":true})
        .await
    {
        Ok(Some(latest)) => latest,
        Ok(None) => {
            if state.cfg.production_ha() {
                save_report_delivery(state, id, "skipped", "Report subscription is disabled or missing.").await;
            }
            return;
        }
        Err(error) => {
            tracing::error!(%id, %error, "Unable to check subscription before scheduled report delivery");
            return;
        }
    };
    let production_ha = state.cfg.production_ha();
    if production_ha && manager_paused(state, &latest).await {
        save_report_delivery(
            state,
            id,
            "skipped",
            "Subscription manager paused delivery.",
        )
        .await;
        return;
    }
    let result = deliver_completed_report(&state.templates, &job, |title, html| async move {
        let value = db::bson_json(if production_ha { &latest } else { sub });
        let emails = recipients(&value);
        let copies = subscriptions::copy_recipients(&value)?;
        if !production_ha {
            return mail::send(state, &emails, &copies, "individual", &title, &html).await;
        }
        for email in &emails {
            lease::delivery(
                state,
                json!(["report", id.to_hex(), email]),
                mail::send(
                    state,
                    std::slice::from_ref(email),
                    &copies,
                    "individual",
                    &title,
                    &html,
                ),
            )
            .await?;
        }
        Ok(())
    })
    .await;
    match result {
        Ok(false) => return,
        Ok(true) => save_report_delivery(state, id, "sent", "").await,
        Err(error) if lease::allowed() => save_report_delivery(state, id, "failed", &error).await,
        Err(_) => {}
    }
}
fn newsletter_source_version(receipt: &Document) -> Option<bson::DateTime> {
    db::date_field(receipt, "source_version_at").or_else(|| db::date_field(receipt, "sent_at"))
}

fn should_send_newsletter_revision(item: &NewsletterMatch, receipt: &Document) -> bool {
    let previous_observation =
        db::date_field(receipt, "news_observed_at").or_else(|| db::date_field(receipt, "sent_at"));
    if !previous_observation.is_some_and(|date| item.observed_at > date) {
        return false;
    }
    match item.change {
        NewsletterChange::RevisedAt(date) => {
            newsletter_source_version(receipt).is_some_and(|version| date > version)
        }
        NewsletterChange::RevisedWithoutDate => true,
        NewsletterChange::New => false,
    }
}

async fn newsletter_receipt(
    history: &mongodb::Collection<Document>,
    subscription: ObjectId,
    email: &str,
    item: &NewsletterMatch,
) -> Result<Option<Document>, mongodb::error::Error> {
    let lookup = history.find_one(doc! {
        "subscription_id": subscription, "email": email, "source_collection": &item.source,
        "$or": [
            {"selection_id": &item.selection_id},
            {"members.selection_id": &item.selection_id},
        ],
    });
    if !item.revision_delivery_allowed {
        return lookup.projection(doc! {"_id": 1}).await;
    }
    let Some(receipt) = lookup.sort(doc! {"sent_at": -1, "_id": -1}).await? else {
        return Ok(None);
    };
    if let Ok(members) = receipt.get_array("members") {
        let member = members
            .iter()
            .filter_map(Bson::as_document)
            .find(|member| member.get_str("selection_id") == Ok(item.selection_id.as_str()));
        return Ok(member.map(|member| {
            let mut member = member.clone();
            if let Ok(sent_at) = receipt.get_datetime("sent_at") {
                member.insert("sent_at", *sent_at);
            }
            member
        }));
    }
    Ok(Some(receipt))
}

struct NewsletterDelivery {
    change: NewsletterChange,
    source_version_at: Option<bson::DateTime>,
}

async fn newsletter_delivery_due(
    history: &mongodb::Collection<Document>,
    subscription: ObjectId,
    email: &str,
    item: &NewsletterMatch,
) -> Result<Option<NewsletterDelivery>, mongodb::error::Error> {
    let receipt = newsletter_receipt(history, subscription, email, item).await?;
    let change = match receipt.as_ref() {
        Some(receipt)
            if item.revision_delivery_allowed && should_send_newsletter_revision(item, receipt) =>
        {
            item.change
        }
        None if item.first_delivery_allowed => {
            if item.change.is_revision() {
                // Allow a retry of the initial observation for recipients still due.
                // An older delivery means this record is already a revision for this subscription.
                let earlier = doc! {"$lt": item.observed_at};
                let previously_sent = history
                    .find_one(doc! {
                        "subscription_id": subscription, "source_collection": &item.source,
                        "$or": [
                            {"selection_id": &item.selection_id, "news_observed_at": &earlier},
                            {"selection_id": &item.selection_id, "news_observed_at":Bson::Null,"sent_at": &earlier},
                            {"members": {"$elemMatch": {"selection_id": &item.selection_id, "news_observed_at": &earlier}}},
                        ],
                    })
                    .projection(doc! {"_id":1})
                    .await?;
                if previously_sent.is_some() {
                    return Ok(None);
                }
            }
            NewsletterChange::New
        }
        _ => return Ok(None),
    };
    Ok(Some(NewsletterDelivery {
        change,
        source_version_at: item
            .source_version_at
            .max(receipt.as_ref().and_then(newsletter_source_version)),
    }))
}

async fn newsletters_tick(
    state: &AppState,
    sub: &Document,
    mut send: impl AsyncFnMut(
        &AppState,
        &String,
        &mail::CopyRecipients,
        &str,
        &str,
    ) -> Result<(), String>,
) {
    let id = match sub.get_object_id("_id") {
        Ok(v) => v,
        Err(_) => return,
    };
    let Ok(saved_profile) = sub.get_document("newsletter_profile") else {
        return;
    };
    if !db::bool_field(saved_profile, "enabled") {
        return;
    }
    // Protect the cursor from a tick that started before a settings change.
    let mut snapshot = doc! {"_id":id, "newsletter_profile.enabled":true};
    for field in [
        "delivery_cursor",
        "cve_delivery_cutoff",
        "filters_hash",
        "filters",
        "send_updated_news",
        "combine_related_cves",
    ] {
        snapshot.insert(
            format!("newsletter_profile.{field}"),
            saved_profile.get(field).cloned().unwrap_or(Bson::Null),
        );
    }
    snapshot.insert(
        NEWSLETTER_UPDATES_ENABLED_AT,
        sub.get(NEWSLETTER_UPDATES_ENABLED_AT)
            .cloned()
            .unwrap_or(Bson::Null),
    );
    let subscription_rows = db::collection(&state.web, "sub_account");
    let value = db::bson_json(sub);
    let profile = &value["newsletter_profile"];
    // A subscription follows news from its last change onward: whenever the
    // subscription scope changes (filters, enabled state), the cursor
    // restarts at now and the historical backlog is intentionally skipped.
    let filters_hash =
        text_hash(&json!({"enabled":profile["enabled"],"filters":profile["filters"]}));
    let cursor = profile["delivery_cursor"].as_str().unwrap_or("");
    if cursor.is_empty() || profile["filters_hash"].as_str().unwrap_or("") != filters_hash {
        let now = chrono::Utc::now().to_rfc3339();
        let _ = subscription_rows
            .update_one(
                snapshot,
                doc! {"$set":{
                    "newsletter_profile.delivery_cursor": &now,
                    "newsletter_profile.cve_delivery_cutoff": &now,
                    "newsletter_profile.filters_hash": filters_hash,
                }},
            )
            .await;
        return;
    }
    let emails = recipients(&value);
    if emails.is_empty() {
        newsletter_failure(state, id, "Newsletter subscription has no recipients.").await;
        return;
    }
    let copies = match subscriptions::copy_recipients(&value) {
        Ok(value) => value,
        Err(error) => {
            newsletter_failure(state, id, &error).await;
            return;
        }
    };
    let config = newsletters::template_config(state).await;
    let email_settings = newsletters::validate_email_settings(&profile["email_settings"])
        .ok()
        .flatten()
        .unwrap_or(Value::Null);
    let Some(cursor_time) = chrono::DateTime::parse_from_rfc3339(cursor)
        .ok()
        .map(|value| value.with_timezone(&chrono::Utc))
    else {
        newsletter_failure(state, id, "Newsletter delivery cursor is invalid.").await;
        return;
    };
    // Preserve the publication cutoff when another source advances the delivery cursor.
    let publication_cutoff = subscriptions::newsletter_publication_cutoff(
        profile,
        bson::DateTime::from_millis(cursor_time.timestamp_millis()),
    );
    let updates_enabled_at = if db::bool_field(saved_profile, "send_updated_news") {
        db::date_field(sub, NEWSLETTER_UPDATES_ENABLED_AT)
    } else {
        None
    };
    let mut delivered = match combined_newsletters::recover(state, id).await {
        Ok(recovered) => recovered,
        Err(error) => {
            newsletter_failure(state, id, &error).await;
            return;
        }
    };
    // Product-filtered subscriptions keep the same cursor when grouping is toggled.
    let uses_scrape_completion = combined_newsletters::uses_scrape_completion(state, profile);
    let grouping = uses_scrape_completion && profile["combine_related_cves"] == true;
    let batch = if uses_scrape_completion {
        subscriptions::match_finished_scrapes(state, profile, cursor_time, updates_enabled_at, 100)
            .await
            .map_err(|error| format!("Unable to query finished newsletter scrapes: {error}"))
    } else {
        subscriptions::match_profile_after(state, profile, cursor_time, updates_enabled_at, 100)
            .await
    };
    let batch = match batch {
        Ok(batch) => batch,
        Err(error) => {
            newsletter_failure(state, id, &error).await;
            return;
        }
    };
    let mut delivery_snapshot = snapshot.clone();
    for field in ["emails", "cc", "bcc"] {
        delivery_snapshot.insert(field, sub.get(field).cloned().unwrap_or(Bson::Null));
    }
    delivery_snapshot.insert(
        "newsletter_profile.email_settings",
        saved_profile
            .get("email_settings")
            .cloned()
            .unwrap_or(Bson::Null),
    );
    if grouping {
        let settings = combined_newsletters::DeliverySettings {
            subscription_id: id,
            owner: sub.get_object_id("managed_by_user_id").ok(),
            snapshot: &delivery_snapshot,
            template_config: &config,
            email_settings: &email_settings,
            copies: &copies,
        };
        match combined_newsletters::deliver(state, &settings, &batch.items, &emails, &mut send)
            .await
        {
            Ok(Some(sent)) => delivered |= sent,
            Ok(None) => return,
            Err(error) => {
                newsletter_failure(state, id, &error).await;
                return;
            }
        }
    }
    let history = db::collection(&state.web, "newsletter_deliveries");
    for item in batch.items {
        let source = &item.source;
        let selection_id = &item.selection_id;
        let mut pending = Vec::new();
        for email in &emails {
            match newsletter_delivery_due(&history, id, email, &item).await {
                Ok(Some(delivery)) => pending.push((email, delivery)),
                Ok(None) => {}
                Err(error) => {
                    newsletter_failure(
                        state,
                        id,
                        &format!("Unable to read newsletter delivery history: {error}"),
                    )
                    .await;
                    return;
                }
            }
        }
        if pending.is_empty() {
            continue;
        }
        let newsletter = newsletters::normalize_with_email_settings(
            &db::news_json(&item.document),
            source,
            &config,
            &email_settings,
        );
        let html = match newsletters::render_html(state, source, &newsletter) {
            Ok(html) => html,
            Err(error) => {
                newsletter_failure(
                    state,
                    id,
                    &format!("Unable to render newsletter email: {error}"),
                )
                .await;
                return;
            }
        };
        let subject = newsletter["subject"]
            .as_str()
            .unwrap_or("Security newsletter");
        for (
            email,
            NewsletterDelivery {
                change,
                source_version_at,
            },
        ) in pending
        {
            let _account_changes = auth::ACCOUNT_CHANGES.read().await;
            match subscription_rows
                .find_one(delivery_snapshot.clone())
                .projection(doc! {"_id": 1})
                .await
            {
                Ok(Some(_)) => {}
                Ok(None) => return,
                Err(error) => {
                    newsletter_failure(
                        state,
                        id,
                        &format!("Unable to check newsletter settings: {error}"),
                    )
                    .await;
                    return;
                }
            }
            let revised = change.is_revision();
            let subject = if revised {
                format!("[Updated] {subject}")
            } else {
                subject.to_owned()
            };
            let revision = match change {
                NewsletterChange::New => None,
                NewsletterChange::RevisedAt(date) => Some(date.timestamp_millis()),
                NewsletterChange::RevisedWithoutDate => Some(item.observed_at.timestamp_millis()),
            };
            let delivery_key = json!([
                "newsletter",
                id.to_hex(),
                source,
                selection_id,
                revision,
                email
            ]);
            if let Err(error) = lease::delivery(
                state,
                delivery_key,
                send(state, email, &copies, &subject, &html),
            )
            .await
            {
                newsletter_failure(state, id, &error).await;
                return;
            }
            let mut receipt = doc! {"subscription_id":id,"email":email,"source_provider":source,"source_collection":source,"selection_id":selection_id,"title":newsletter["title"].as_str().unwrap_or(""),"subject":&subject,"database":&state.cfg.vulnerabilities_database,"sent_at":bson::DateTime::now(),
            "news_observed_at": item.observed_at, "is_update": revised};
            if let Some(version) = source_version_at {
                receipt.insert("source_version_at", version);
            }
            if let Ok(owner) = sub.get_object_id("managed_by_user_id") {
                receipt.insert("managed_by_user_id", owner);
            }
            if let Err(error) = history.insert_one(receipt).await {
                newsletter_failure(
                    state,
                    id,
                    &format!("Email was sent to {email}, but delivery history could not be saved: {error}"),
                )
                .await;
                return;
            }
            delivered = true;
        }
    }
    if let Some(cursor) = batch.last_scanned_at {
        newsletter_success(state, snapshot, &cursor, publication_cutoff, delivered).await;
    }
}
async fn tick(state: &AppState) {
    heartbeat(state).await;
    if state.cfg.production_ha() {
        pending_report_deliveries(state).await;
    }
    let subscriptions = db::find_many(&state.web, "sub_account", doc! {}, 5000)
        .await
        .unwrap_or_default();
    for sub in subscriptions {
        if manager_paused(state, &sub).await {
            continue;
        }
        scheduled_report(state, &sub).await;
        newsletters_tick(state, &sub, async |state, email, copies, subject, html| {
            mail::send(
                state,
                std::slice::from_ref(email),
                copies,
                "individual",
                subject,
                html,
            )
            .await
        })
        .await;
        newsletter_statistics::scheduled_tick(state, &sub).await;
    }
}
pub fn start(state: AppState) {
    tokio::spawn(async move {
        let owner = ObjectId::new();
        let mut timer = interval(Duration::from_secs(30));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            if state.cfg.production_ha() {
                let _update_lock = if let Some(path) = std::env::var_os("CITIC_VULNEWS_MAIL_LOCK") {
                    let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) else {
                        continue;
                    };
                    if file.try_lock().is_err() {
                        continue;
                    }
                    Some(file)
                } else {
                    None
                };
                lease::run(&state, owner, tick(&state)).await;
            } else {
                tick(&state).await;
            }
        }
    });
}

#[cfg(test)]
mod newsletter_delivery_tests {
    use super::*;
    use crate::reviews::search_tests::test_state;

    const FIRST: &str = "first@example.test";
    const SECOND: &str = "second@example.test";
    const NEW_RECIPIENT: &str = "new@example.test";

    fn date(day: u32) -> bson::DateTime {
        bson::DateTime::parse_rfc3339_str(format!("2026-01-{day:02}T00:00:00Z")).unwrap()
    }

    fn subscription(emails: &[&str], after: u32) -> Document {
        let filters = json!({"sources":["nvd","cve"],"status":["High"]});
        let filters_hash = text_hash(&json!({"enabled":true,"filters":filters}));
        doc! {
            "_id":ObjectId::new(), "emails":emails,
            "newsletter_profile":{
                "enabled":true, "filters":db::json_doc(&filters).unwrap(), "filters_hash":filters_hash,
                "delivery_cursor":date(after).try_to_rfc3339_string().unwrap(),
            }
        }
    }

    fn advisory(id: &str, provider: &str, observed: u32) -> Document {
        doc! {
            "_id":id, "title":id, "severity":"High", "source":{"provider":provider},
            "observed_at":date(observed),
        }
    }

    fn receipt(id: ObjectId, email: &str, source: &str, selection: &str, sent: u32) -> Document {
        doc! {
            "subscription_id":id,"email":email,"source_collection":source,
            "selection_id":selection,"sent_at":date(sent),
        }
    }

    fn cursor(subscription: &Document) -> bson::DateTime {
        let profile = subscription.get_document("newsletter_profile").unwrap();
        db::date_field(profile, "delivery_cursor").unwrap()
    }

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn scheduled_newsletter_email_settings_inherit_and_render_per_subscription() {
        use crate::reviews::search_tests::report_request;
        use axum::{
            body::to_bytes,
            http::{Method, StatusCode},
        };

        let state = test_state().await;
        let subscriptions = db::collection(&state.web, "sub_account");
        let news = db::collection(&state.vuln, "news");
        let templates = db::collection(&state.web, "newsletter_template_config");
        let common =
            doc! {"subject":"Shared {{title}}","extra":"Shared note","footer":"Shared footer"};
        templates
            .insert_one(doc! {"_id":"newsletter_default","common":common})
            .await
            .unwrap();
        let settings = [
            doc! {"subject":"First {{title}}","extra":"<strong>First note</strong>"},
            doc! {"subject":"Second {{title}}","footer":""},
        ];
        let owner = ObjectId::new();
        let mut profiles = Vec::new();
        for (email, settings) in [FIRST, SECOND].into_iter().zip(settings) {
            let mut sub = subscription(&[email], 2);
            sub.insert("owner_user_id", owner);
            sub.insert(NEWSLETTER_UPDATES_ENABLED_AT, date(2));
            let profile = sub.get_document_mut("newsletter_profile").unwrap();
            profile.insert("send_updated_news", true);
            profile.insert("email_settings", settings);
            subscriptions.insert_one(&sub).await.unwrap();
            profiles.push(sub);
        }
        let selection = "nvd:2026-12345";
        let mut sample = db::json_doc(&newsletters::email_preview_sample("nvd")).unwrap();
        sample.insert("_id", selection);
        sample.insert("observed_at", date(3));
        sample.insert("change_type", "new");
        news.insert_one(sample).await.unwrap();

        let mut delivered = Vec::new();
        for sub in &profiles {
            let request = report_request(
                &state,
                Method::POST,
                "/api/subscriptions/newsletter-email-preview",
                json!({"subscription_id":sub.get_object_id("_id").unwrap().to_hex()}),
            );
            let response = subscriptions::handle(&state, &request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let preview: Value = serde_json::from_slice(&body).unwrap();
            newsletters_tick(&state, sub, async |_, address, _, subject, html| {
                assert_eq!(preview["subject"], subject);
                assert_eq!(preview["html"], html);
                delivered.push((address.clone(), subject.to_owned(), html.to_owned()));
                Ok(())
            })
            .await;
        }
        assert_eq!(delivered.len(), 2);
        assert_eq!(
            (&delivered[0].0[..], &delivered[0].1[..]),
            (FIRST, "First CVE-2026-12345")
        );
        assert!(delivered[0].2.contains("<strong>First note</strong>"));
        assert!(delivered[0].2.contains("Shared footer"));
        assert_eq!(
            (&delivered[1].0[..], &delivered[1].1[..]),
            (SECOND, "Second CVE-2026-12345")
        );
        assert!(delivered[1].2.contains("Shared note"));
        assert!(!delivered[1].2.contains("Shared footer"));

        templates
            .update_one(
                doc! {"_id":"newsletter_default"},
                doc! {
                    "$set":{"common.extra":"New shared note","common.footer":"New shared footer"},
                },
            )
            .await
            .unwrap();
        news.update_one(
            doc! {"_id":selection},
            doc! {
                "$set":{"change_type":"updated","updated_at":date(4),"observed_at":date(5)},
            },
        )
        .await
        .unwrap();
        delivered.clear();
        for sub in profiles {
            let saved = subscriptions
                .find_one(doc! {"_id":sub["_id"].clone()})
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cursor(&saved), date(3));
            newsletters_tick(&state, &saved, async |_, address, _, subject, html| {
                delivered.push((address.clone(), subject.to_owned(), html.to_owned()));
                Ok(())
            })
            .await;
        }
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0].1, "[Updated] First CVE-2026-12345");
        assert!(
            delivered[0].2.contains("<strong>First note</strong>")
                && delivered[0].2.contains("New shared footer")
        );
        assert_eq!(delivered[1].1, "[Updated] Second CVE-2026-12345");
        assert!(
            delivered[1].2.contains("New shared note")
                && !delivered[1].2.contains("New shared footer")
        );
        state.web.drop().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn newsletter_defaults_skip_revisions_before_counting_the_batch() {
        let state = test_state().await;
        let subscriptions = db::collection(&state.web, "sub_account");
        let news = db::collection(&state.vuln, "news");
        let history = db::collection(&state.web, "newsletter_deliveries");
        let sub = subscription(&[FIRST], 2);
        let id = sub.get_object_id("_id").unwrap();
        subscriptions.insert_one(&sub).await.unwrap();
        let mut explicit_off = subscription(&[SECOND], 2);
        explicit_off
            .get_document_mut("newsletter_profile")
            .unwrap()
            .insert("send_updated_news", false);
        let off_id = explicit_off.get_object_id("_id").unwrap();
        subscriptions.insert_one(&explicit_off).await.unwrap();

        let revisions = (0..101).map(|index| {
            let provider = if index % 2 == 0 { "nvd" } else { "cve" };
            let mut document = advisory(&format!("{provider}:revision-{index}"), provider, 3);
            if provider == "cve" {
                document.insert("published_at", date(1));
            }
            document.insert("updated_at", date(2));
            document
        });
        news.insert_many(revisions).await.unwrap();
        history
            .insert_one(receipt(id, FIRST, "nvd", "nvd:revision-0", 1))
            .await
            .unwrap();

        let mut equal_dates = advisory("nvd:2026-12345", "nvd", 4);
        equal_dates.insert("published_at", date(4));
        equal_dates.insert("updated_at", date(4));
        let mut explicitly_new = advisory("cve:first", "cve", 4);
        explicitly_new.insert("published_at", date(1));
        explicitly_new.insert("updated_at", "2026-01-03T01:00:00+08:00");
        explicitly_new.insert("change_type", "new");
        let mut last_revision = advisory("cve:last-revision", "cve", 5);
        last_revision.insert("change_type", "updated");
        news.insert_many([equal_dates, explicitly_new, last_revision])
            .await
            .unwrap();

        for (subscription, id, recipient) in [(&sub, id, FIRST), (&explicit_off, off_id, SECOND)] {
            let mut emails = Vec::new();
            let mut nvd_delivered = false;
            newsletters_tick(&state, subscription, async |_, email, _, subject, html| {
                assert!(!subject.starts_with("[Updated]"));
                if html.contains("NVD Security Advisory") {
                    assert_eq!(subject, "Security newsletter: CVE-2026-12345");
                    assert!(html.contains("CVE-2026-12345</li>"));
                    nvd_delivered = true;
                }
                emails.push(email.clone());
                Ok(())
            })
            .await;
            assert!(nvd_delivered);
            assert_eq!(emails, [recipient, recipient]);
            assert_eq!(
                history
                    .count_documents(doc! {"subscription_id":id,"is_update":true})
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(
                history
                    .count_documents(doc! {
                        "subscription_id":id,"email":recipient,"is_update":false,
                        "selection_id":{"$in":["nvd:2026-12345","cve:first"]},
                    })
                    .await
                    .unwrap(),
                2
            );
            let saved = subscriptions
                .find_one(doc! {"_id":id})
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cursor(&saved), date(5));
            newsletters_tick(&state, subscription, async |_, _, _, _, _| {
                panic!("a normal advisory was delivered twice")
            })
            .await;
        }
        state.web.drop().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn first_delivery_survives_source_revision_metadata() {
        use std::collections::BTreeSet;

        let mut state = test_state().await;
        state.cfg.file = json!({"newsletter":{"cve_grouping_enabled":true}});
        let subscriptions = db::collection(&state.web, "sub_account");
        let news = db::collection(&state.vuln, "news");
        let runs = db::collection(&state.vuln, "news_scrape_runs");
        let history = db::collection(&state.web, "newsletter_deliveries");
        let providers = ["nvd", "cve", "github_advisory", "qianxin", "hkcert"];
        let mut expected_critical = BTreeSet::new();
        let mut unrated = Vec::new();

        for (index, provider) in providers.iter().copied().enumerate() {
            let run = format!("{provider}-first-delivery-fixture");
            runs.insert_one(
                doc! {"_id":&run,"provider":provider,"status":"completed","finished_at":date(7)},
            )
            .await
            .unwrap();
            let marker = (provider == "cve").then_some("updated");
            for (number, severity, published, marker) in [
                (1, Some("Critical"), Some(4), marker),
                (2, Some("Critical"), Some(3), marker),
                (3, Some("Critical"), Some(1), marker),
                (4, Some("Critical"), Some(4), Some("updated")),
                (5, Some("High"), Some(4), marker),
                (6, None, Some(4), marker),
                (7, Some("Critical"), None, Some("updated")),
            ] {
                let code = format!("CVE-2026-91{index}{number:02}");
                let selection_id = format!("{provider}:{code}");
                let mut row = advisory(&selection_id, provider, 6);
                row.insert("code", &code);
                if let Some(day) = published {
                    row.insert("published_at", date(day));
                }
                row.insert(
                    "updated_at",
                    bson::DateTime::from_millis(
                        date(published.unwrap_or(5)).timestamp_millis() + 120,
                    ),
                );
                row.insert(
                    "details",
                    doc! {
                        "description":"An Acme Gateway advisory.",
                        "affected_products":["cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"],
                        "scrape_run_id":&run,
                    },
                );
                if let Some(severity) = severity {
                    row.insert("severity", severity);
                } else {
                    row.remove("severity");
                }
                if let Some(marker) = marker {
                    row.insert("change_type", marker);
                }
                match number {
                    1 | 2 | 4 => {
                        expected_critical.insert(selection_id);
                    }
                    6 => unrated.push(selection_id),
                    _ => {}
                }
                news.insert_one(row).await.unwrap();
            }
        }

        for (with_inventory, include_unknown) in [(false, false), (true, false), (true, true)] {
            let mut sub = subscription(&[FIRST], 3);
            let id = sub.get_object_id("_id").unwrap();
            let mut filters = json!({"sources":providers,"status":["Critical"],"include_unknown":include_unknown});
            if with_inventory {
                filters["vendor_product_filter"] =
                    json!({"enabled":true,"rows":[{"vendor":"Acme","product":"Gateway"}]});
            }
            let profile = sub.get_document_mut("newsletter_profile").unwrap();
            profile.insert("filters", db::json_doc(&filters).unwrap());
            profile.insert(
                "filters_hash",
                text_hash(&json!({"enabled":true,"filters":filters})),
            );
            profile.insert(
                "cve_delivery_cutoff",
                date(2).try_to_rfc3339_string().unwrap(),
            );
            subscriptions.insert_one(&sub).await.unwrap();

            let mut sent = 0;
            newsletters_tick(&state, &sub, async |_, _, _, subject, html| {
                assert!(!subject.starts_with("[Updated]"));
                assert!(!html.is_empty());
                sent += 1;
                Ok(())
            })
            .await;
            let mut expected = expected_critical.clone();
            if include_unknown {
                expected.extend(unrated.iter().cloned());
            }
            let delivered = history
                .distinct(
                    "selection_id",
                    doc! {"subscription_id":id,"is_update":false},
                )
                .await
                .unwrap()
                .into_iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect::<BTreeSet<_>>();
            assert_eq!(
                delivered, expected,
                "product list: {with_inventory}, include unknown: {include_unknown}"
            );
            assert_eq!(sent, expected.len());

            let saved = subscriptions
                .find_one(doc! {"_id":id})
                .await
                .unwrap()
                .unwrap();
            assert_eq!(cursor(&saved), date(if with_inventory { 7 } else { 6 }));
            assert_eq!(
                db::date_field(
                    saved.get_document("newsletter_profile").unwrap(),
                    "cve_delivery_cutoff"
                ),
                Some(date(2)),
            );
            newsletters_tick(&state, &saved, async |_, _, _, _, _| {
                panic!("already delivered advisory was sent again")
            })
            .await;
        }
        state.web.drop().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn opted_in_newsletter_retries_revisions_by_recipient_and_source_version() {
        let state = test_state().await;
        let subscriptions = db::collection(&state.web, "sub_account");
        let news = db::collection(&state.vuln, "news");
        let history = db::collection(&state.web, "newsletter_deliveries");
        let old_settings = subscription(&[FIRST, SECOND, NEW_RECIPIENT], 2);
        let id = old_settings.get_object_id("_id").unwrap();
        let mut sub = old_settings.clone();
        sub.get_document_mut("newsletter_profile")
            .unwrap()
            .insert("send_updated_news", true);
        sub.insert(NEWSLETTER_UPDATES_ENABLED_AT, date(4));
        subscriptions.insert_one(&sub).await.unwrap();

        let mut early = advisory("nvd:early", "nvd", 4);
        early.insert("updated_at", date(3));
        let mut revised = advisory("nvd:revised", "nvd", 6);
        revised.insert("published_at", date(3));
        revised.insert("updated_at", date(5));
        let mut marked = advisory("cve:marked", "cve", 7);
        marked.insert("change_type", "updated");
        marked.insert("updated_at", date(1));
        marked.insert("published_at", date(1));
        news.insert_many([early, revised, marked]).await.unwrap();
        history
            .insert_many([
                receipt(id, FIRST, "nvd", "nvd:early", 2),
                receipt(id, FIRST, "nvd", "nvd:revised", 4),
                receipt(id, SECOND, "nvd", "nvd:revised", 4),
                receipt(id, NEW_RECIPIENT, "cve", "nvd:revised", 2),
                receipt(ObjectId::new(), NEW_RECIPIENT, "nvd", "nvd:revised", 2),
                receipt(id, SECOND, "cve", "cve:marked", 2),
            ])
            .await
            .unwrap();

        newsletters_tick(&state, &old_settings, async |_, _, _, _, _| {
            panic!("a tick started before opt-in sent a revision")
        })
        .await;
        let saved = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cursor(&saved), date(2));

        let mut attempted = Vec::new();
        newsletters_tick(&state, &sub, async |_, email, _, subject, html| {
            assert!(subject.starts_with("[Updated] "));
            assert!(!html.trim().is_empty());
            attempted.push(email.clone());
            if email == SECOND {
                Err("simulated SMTP failure".into())
            } else {
                Ok(())
            }
        })
        .await;
        assert_eq!(attempted, [FIRST, SECOND]);
        let saved = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cursor(&saved), date(2));
        assert_eq!(
            history
                .count_documents(doc! {"subscription_id":id, "is_update":true})
                .await
                .unwrap(),
            1
        );

        attempted.clear();
        newsletters_tick(&state, &saved, async |_, email, _, subject, _| {
            assert!(subject.starts_with("[Updated] "));
            attempted.push(email.clone());
            Ok(())
        })
        .await;
        assert_eq!(attempted, [SECOND, SECOND]);
        assert_eq!(
            history
                .count_documents(doc! {
                    "subscription_id":id, "source_provider":"nvd", "selection_id":"nvd:revised",
                    "source_version_at":date(5), "news_observed_at":date(6), "is_update":true,
                })
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            history
                .count_documents(doc! {
                    "subscription_id":id, "email":SECOND, "selection_id":"cve:marked",
                    "news_observed_at":date(7), "is_update":true,
                })
                .await
                .unwrap(),
            1
        );
        let saved = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cursor(&saved), date(7));

        news.update_one(
            doc! {"_id":"nvd:revised"},
            doc! {"$set":{"observed_at":date(8)}},
        )
        .await
        .unwrap();
        newsletters_tick(&state, &saved, async |_, _, _, _, _| {
            panic!("a fresh observation of the same dated revision was sent twice")
        })
        .await;
        let saved = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cursor(&saved), date(8));
        state.web.drop().await.unwrap();
    }
}

#[cfg(test)]
mod report_delivery_tests {
    use super::*;
    use crate::reviews::search_tests::{report_request, test_state, wait_for_report};
    use axum::{
        Json, Router,
        body::to_bytes,
        http::{Method, StatusCode, header},
        routing::post,
    };
    use tokio::{net::TcpListener, sync::mpsc, time};

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn filtered_and_scheduled_ai_reports_use_mongodb_evidence() {
        let mut state = test_state().await;
        state.cfg.vulnerabilities_collection = "report_fixture_news".into();
        let (tx, mut evidence_batches) = mpsc::unbounded_channel();
        let llama = Router::new().route("/v1/chat/completions", post(move |Json(body): Json<Value>| {
            let tx = tx.clone();
            async move {
                let prompt = body["messages"][1]["content"].as_str().unwrap();
                let (_, data) = prompt.rsplit_once("\nSources: ").unwrap();
                let sources: Vec<Value> = serde_json::from_str(data).unwrap();
                let findings = sources.iter().map(|source| {
                    let refs = source["evidence"].as_array().unwrap().iter()
                        .map(|entry| entry["number"].clone()).collect::<Vec<_>>();
                    let mut finding = json!({
                        "source":source["source"], "cves":source["cves"], "title":source["title"],
                        "impact":"Confirm whether the installation is affected.",
                        "action":"Investigate", "recommendation":"Check the vendor advisory.",
                        "refs":refs
                    });
                    if source["cves"] != json!([]) {
                        finding["product"] = json!("Widget");
                        finding["action"] = json!("Patch or upgrade");
                        finding["recommendation"] = json!("Upgrade Widget to 2.0.");
                        finding["fix_marker"] = json!("2.0");
                    }
                    finding
                }).collect::<Vec<_>>();
                tx.send(sources).unwrap();
                Json(json!({"choices":[{"message":{"content":json!({"findings":findings}).to_string()}}]}))
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.cfg.file["enriched"] = json!({
            "llm_base_url": format!("http://{}/v1", listener.local_addr().unwrap()),
            "llm_model": "report-fixture"
        });
        let server = tokio::spawn(async move { axum::serve(listener, llama).await.unwrap() });

        let cve = "CVE-2026-23456";
        let now = chrono::Utc::now();
        let observed = |days: i64| {
            bson::DateTime::from_millis((now - chrono::Duration::days(days)).timestamp_millis())
        };
        let advisory = |id: &str, days, title: &str, url: &str, cves: Vec<&str>| {
            doc! {
                "_id":id, "observed_at":observed(days), "title":title, "cve_ids":cves,
                "source":{"provider":"vendor_fixture","detail_url":url},
                "details":{"recommendation":format!("For {cve}, upgrade Widget to 2.0.")}
            }
        };
        let primary_url = "https://example.test/nvd/advisory";
        let patch_url = "https://example.test/vendor/patch";
        let legacy_url = "https://example.test/vendor/legacy";
        let history_url = "https://example.test/vendor/history";
        let news = db::collection(&state.vuln, &state.cfg.vulnerabilities_collection);
        news.insert_many([
            doc! {
                "_id":"nvd:2026-23456", "code":"2026-23456", "title":"Widget security update",
                "severity":"High", "observed_at":observed(0),
                "source":{"provider":"nvd","detail_url":primary_url},
                "details":{"description":"Review the affected Widget installations.",
                    "reference_links":[history_url]}
            },
            doc! {
                "_id":"the_hacker_news:office-update", "title":"Office security news",
                "observed_at":observed(0),
                "source":{"provider":"the_hacker_news","detail_url":"https://example.test/news"},
                "details":{"summary":"Review administrative access controls."}
            },
            advisory(
                "wrong-suffix",
                8,
                "Similar ID",
                "https://example.test/wrong",
                vec!["CVE-2026-234567"],
            ),
            advisory(
                "duplicate-current",
                8,
                "Duplicate of primary",
                primary_url,
                vec![cve],
            ),
            advisory(
                "newest",
                9,
                "Vendor update",
                patch_url,
                vec![cve, "CVE-2026-34567"],
            ),
            advisory(
                "duplicate",
                10,
                "Duplicate vendor update",
                patch_url,
                vec![cve],
            ),
            doc! {
                "_id":"cve:2026-23456", "code":"2026-23456", "title":"Legacy CVE record",
                "observed_at":observed(11), "source":{"provider":"cve","detail_url":legacy_url},
                "details":{"description":"Check affected Widget editions."}
            },
            advisory(
                "title-match",
                12,
                "Older note for cve-2026-23456",
                history_url,
                vec![],
            ),
            advisory(
                "over-limit",
                13,
                "Oldest update",
                "https://example.test/vendor/oldest",
                vec![cve],
            ),
        ])
        .await
        .unwrap();

        let primary_sources = ["nvd", "the_hacker_news"];
        let request = report_request(
            &state,
            Method::POST,
            "/api/reports",
            json!({
                "filters":{"source_provider":primary_sources,"status":["High"],"time_window":"week"}
            }),
        );
        let response = reports::handle(&state, &request).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let accepted: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
        let manual_id = db::object_id(accepted["id"].as_str().unwrap()).unwrap();
        let manual_job = wait_for_report(&state, manual_id).await;
        assert_eq!(manual_job.get_str("input_source"), Ok("review_filters"));

        let subscription_id = ObjectId::new();
        let subscription = doc! {
            "_id":subscription_id, "emails":[],
            "report_profile":{"enabled":true,"schedule_enabled":true,
                "next_run_at":bson::DateTime::from_millis(now.timestamp_millis() - 1000),
                "generation_mode":"enriched_weekly",
                "filters":{"collections_mode":"selected","sources":primary_sources.as_slice(),
                    "status":["High"],"time_window":"week"}}
        };
        let subs = db::collection(&state.web, "sub_account");
        subs.insert_one(&subscription).await.unwrap();
        scheduled_report(&state, &subscription).await;
        let saved_sub = subs
            .find_one(doc! {"_id":subscription_id})
            .await
            .unwrap()
            .unwrap();
        let profile = saved_sub.get_document("report_profile").unwrap();
        let scheduled_id = db::object_id(profile.get_str("last_job_id").unwrap()).unwrap();
        let scheduled_job = wait_for_report(&state, scheduled_id).await;

        for job in [&manual_job, &scheduled_job] {
            assert_eq!(job.get_i64("source_count"), Ok(2));
            assert_eq!(job.get_str("provider"), Ok("MongoDB + llama-server"));
            let saved = db::bson_json(job.get_document("report").unwrap());
            let rendered = reports::render_grouped_report(&state.templates, &saved, "en").unwrap();
            assert!(rendered.contains("Office security news"));
            assert!(rendered.contains("Upgrade Widget to 2.0."));
            assert!(!rendered.contains("CVE-2026-34567"));
            let references = saved["products"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|group| group["references"].as_array().unwrap().iter())
                .collect::<Vec<_>>();
            for link in [primary_url, patch_url, legacy_url, history_url] {
                assert_eq!(
                    references
                        .iter()
                        .filter(|reference| reference["url"] == link)
                        .count(),
                    1,
                    "{link}"
                );
            }

            let batch = evidence_batches.try_recv().unwrap();
            let cve_record = batch
                .iter()
                .find(|record| record["cves"] == json!([cve]))
                .unwrap();
            let evidence = cve_record["evidence"].as_array().unwrap();
            assert_eq!(evidence.len(), 4);
            assert!(evidence.iter().any(|entry| {
                entry["reference"]["url"] == patch_url
                    && entry["text"]
                        .as_str()
                        .unwrap()
                        .contains("upgrade Widget to 2.0")
            }));
            let article = batch
                .iter()
                .find(|record| record["cves"] == json!([]))
                .unwrap();
            assert_eq!(article["evidence"].as_array().unwrap().len(), 1);
        }
        let jobs = db::collection(&state.web, "report_jobs");
        time::timeout(Duration::from_secs(5), async {
            loop {
                let job = jobs
                    .find_one(doc! {"_id":scheduled_id})
                    .await
                    .unwrap()
                    .unwrap();
                if job.get_str("delivery_status").is_ok() {
                    break;
                }
                time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        let legacy_id = ObjectId::new();
        jobs.insert_one(doc! {
            "_id": legacy_id, "status":"completed","generation_mode":"enriched_weekly",
            "report":{"title":"Legacy advisory report","executive_summary":{"key_findings":[]},
                "vulnerability_detail_table":{"rows":[{"cve_id":cve,"vendor":"Example"}]}}
        })
        .await
        .unwrap();
        for (id, title) in [
            (manual_id, "Office security news"),
            (legacy_id, "Legacy advisory report"),
        ] {
            for action in ["preview", "download"] {
                let path = format!("/reports/{id}/{action}");
                let request = report_request(&state, Method::GET, &path, Value::Null);
                let response = reports::handle(&state, &request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers().contains_key(header::CONTENT_DISPOSITION),
                    action == "download"
                );
                let html = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                assert!(String::from_utf8_lossy(&html).contains(title));
            }
        }
        server.abort();
        state.vuln.drop().await.unwrap();
    }

    #[tokio::test]
    async fn scheduled_delivery_waits_for_saved_content_and_uses_the_same_report_html() {
        let templates = crate::view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
        let report = json!({"schema_version":2, "title":"Example findings",
            "period":{"start":"2026-12-01","end":"2026-12-01","dated_sources":1},
            "source_count":1,"priority":{"title":"Example finding","cves":["CVE-2026-10001"],"recommendation":"Investigate"},
            "findings":[{"severity":"High","titles":["Example finding"],"cves":["CVE-2026-10001"],
                "impact":["Example impact"],"action":"Investigate","recommendation":"Check affected installations.",
                "references":[{"url":"https://example.test/source","title":"Source"}]}],
            "conclusion":["Check one finding."]});
        let expected = reports::render_grouped_report(&templates, &report, "en").unwrap();
        for status in ["queued", "running", "failed", "cancelled"] {
            let job = doc! {"status":status,"report":db::json_doc(&report).unwrap()};
            let delivered = deliver_completed_report(&templates, &job, |_, _| async {
                panic!("unfinished jobs must never call the mail transport");
            })
            .await
            .unwrap();
            assert!(!delivered);
        }
        let job = doc! {"status":"completed","report":db::json_doc(&report).unwrap()};
        let delivered = deliver_completed_report(&templates, &job, |title, html| async move {
            assert_eq!(title, "Example findings");
            assert_eq!(html, expected);
            Ok(())
        })
        .await
        .unwrap();
        assert!(delivered);
        let error = deliver_completed_report(&templates, &job, |_, _| async {
            Err("Stub delivery error".into())
        })
        .await
        .unwrap_err();
        assert_eq!(error, "Stub delivery error");
    }
}
