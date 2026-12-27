use crate::{AppState, ReqCtx, db, newsletters, render, reviews, view};
use axum::{
    http::{Method, StatusCode},
    response::Response,
};
use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use futures::TryStreamExt;
use mongodb::{
    IndexModel,
    bson::{self, Bson, Document, doc},
    options::IndexOptions,
};
use serde_json::{Value, json};
use std::collections::HashMap;

mod failover;
mod maintenance_alerts;

const CATALOG: &[(&str, &str, &str)] = &[
    ("title", "Title", "The advisory or vulnerability title."),
    (
        "collection",
        "Source collection",
        "The collection that supplied this record.",
    ),
    ("overview", "Overview", "The source summary or description."),
    (
        "table",
        "Source table",
        "A structured table supplied by the source.",
    ),
    ("severity", "Severity", "Severity or risk rating."),
    (
        "cvss",
        "CVSS",
        "CVSS score or vector supplied by the source.",
    ),
    (
        "impacts",
        "Impacts",
        "The effects or consequences described by the source.",
    ),
    (
        "affected",
        "Affected systems",
        "Products, systems, or versions that are affected.",
    ),
    (
        "cves",
        "CVE identifiers",
        "CVE identifiers found in the record.",
    ),
    (
        "recommendations",
        "Recommendations",
        "Fixes, patches, or mitigation guidance.",
    ),
    (
        "references",
        "References",
        "Reference URLs from the source.",
    ),
    (
        "related_links",
        "Related links",
        "Additional source or related URLs.",
    ),
];
fn field_catalog() -> Vec<Value> {
    CATALOG
        .iter()
        .map(|(id, label, description)| json!({"id":id,"label":label,"description":description}))
        .collect()
}
fn canonical_source_url(document: &bson::Document) -> &str {
    document
        .get_document("source")
        .ok()
        .and_then(|source| source.get_str("url").ok())
        .unwrap_or("")
}

fn record_month(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let hong_kong = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    let local = now.with_timezone(&hong_kong);
    let start = hong_kong
        .with_ymd_and_hms(local.year(), local.month(), 1, 0, 0, 0)
        .unwrap()
        .with_timezone(&Utc);
    let (year, month) = if local.month() == 12 {
        (local.year() + 1, 1)
    } else {
        (local.year(), local.month() + 1)
    };
    let next = hong_kong
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .unwrap()
        .with_timezone(&Utc);
    (start, next)
}

fn monthly_record_reset(state: &AppState) -> bool {
    state
        .cfg
        .value(
            "NEWSLETTER_RECORDS_RESET_MONTHLY",
            "/newsletter_records/reset_monthly",
            json!(true),
        )
        .as_bool()
        .unwrap_or(true)
}

fn records_since(
    subscription: &bson::Document,
    now: DateTime<Utc>,
    monthly: bool,
) -> Option<(DateTime<Utc>, bool)> {
    let month = monthly.then(|| record_month(now).0);
    let manual = subscription
        .get_datetime("newsletter_records_reset_at")
        .ok()
        .and_then(|value| DateTime::from_timestamp_millis(value.timestamp_millis()));
    match (month, manual) {
        // A manual reset hides receipts at the reset instant as well.
        (Some(month), Some(manual)) if manual >= month => Some((manual, false)),
        (Some(month), _) => Some((month, true)),
        (None, Some(manual)) => Some((manual, false)),
        _ => None,
    }
}

fn displayed_delivery_filter(
    subscription: &bson::Document,
    since: Option<(DateTime<Utc>, bool)>,
) -> bson::Document {
    let mut filter = match subscription.get("_id") {
        Some(Bson::ObjectId(id)) => doc! {
            "$or": [
                {"subscription_id": id.to_owned()},
                {"subscription_id": id.to_hex()},
            ]
        },
        Some(id) => doc! {"subscription_id": id.to_owned()},
        None => doc! {"subscription_id": Bson::Null},
    };
    if let Some((since, inclusive)) = since {
        let mut boundary = bson::Document::new();
        boundary.insert(
            if inclusive { "$gte" } else { "$gt" },
            bson::DateTime::from_millis(since.timestamp_millis()),
        );
        filter.insert("sent_at", boundary);
    }
    filter
}

fn record_reset_scope(input: &Value) -> Result<bson::Document, &'static str> {
    if input.as_object().is_none_or(|object| object.len() != 1) {
        return Err("Choose one subscription or all newsletter records.");
    }
    match (input.get("all"), input.get("subscription_id")) {
        (Some(Value::Bool(true)), None) => Ok(doc! {"newsletter_profile":{"$type":"object"}}),
        (None, Some(Value::String(id))) => db::object_id(id)
            .map(|id| doc! {"_id":id,"newsletter_profile":{"$type":"object"}})
            .ok_or("Invalid subscription ID."),
        _ => Err("Choose one subscription or all newsletter records."),
    }
}

const NEWSLETTER_DELIVERY_PAGE_SIZE: u64 = 50;
const NEWSLETTER_DELIVERY_MAX_PAGE_SIZE: u64 = 100;
const NEWSLETTER_DELIVERY_MAX_PAGE: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct NewsletterDeliveryQuery {
    search: String,
    from: Option<DateTime<Utc>>,
    to_exclusive: Option<DateTime<Utc>>,
    source: String,
    is_update: Option<bool>,
    page: u64,
    page_size: u64,
}

fn query_value<'a>(ctx: &'a ReqCtx, key: &str) -> Option<&'a str> {
    ctx.query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn hkt_date_boundary(value: &str, next_day: bool) -> Result<DateTime<Utc>, &'static str> {
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| "Dates must use YYYY-MM-DD in Hong Kong time.")?;
    let date = if next_day {
        date.succ_opt()
            .ok_or("The selected date is outside the supported range.")?
    } else {
        date
    };
    let local_midnight = date
        .and_hms_opt(0, 0, 0)
        .ok_or("The selected date is invalid.")?;
    let hong_kong =
        chrono::FixedOffset::east_opt(8 * 3600).ok_or("Hong Kong time zone is unavailable.")?;
    hong_kong
        .from_local_datetime(&local_midnight)
        .single()
        .map(|value| value.with_timezone(&Utc))
        .ok_or("The selected date is invalid.")
}

fn hkt_today_bounds(now: DateTime<Utc>) -> (NaiveDate, DateTime<Utc>, DateTime<Utc>) {
    let hong_kong = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
    let today = now.with_timezone(&hong_kong).date_naive();
    let next_day = today.succ_opt().unwrap();
    let start = hong_kong
        .from_local_datetime(&today.and_hms_opt(0, 0, 0).unwrap())
        .single()
        .unwrap()
        .with_timezone(&Utc);
    let end = hong_kong
        .from_local_datetime(&next_day.and_hms_opt(0, 0, 0).unwrap())
        .single()
        .unwrap()
        .with_timezone(&Utc);
    (today, start, end)
}

fn parse_newsletter_delivery_query(ctx: &ReqCtx) -> Result<NewsletterDeliveryQuery, &'static str> {
    let search = query_value(ctx, "q").unwrap_or("").trim();
    if search.chars().count() > 200 {
        return Err("Search text must be 200 characters or fewer.");
    }
    let source = query_value(ctx, "source").unwrap_or("").trim();
    if source.chars().count() > 100 {
        return Err("Source must be 100 characters or fewer.");
    }

    let from = query_value(ctx, "from")
        .filter(|value| !value.trim().is_empty())
        .map(|value| hkt_date_boundary(value.trim(), false))
        .transpose()?;
    let to_exclusive = query_value(ctx, "to")
        .filter(|value| !value.trim().is_empty())
        .map(|value| hkt_date_boundary(value.trim(), true))
        .transpose()?;
    if from.zip(to_exclusive).is_some_and(|(from, to)| from >= to) {
        return Err("The start date must not be after the end date.");
    }

    let is_update = match query_value(ctx, "change")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "all" => None,
        "new" => Some(false),
        "update" => Some(true),
        _ => return Err("Change must be new or update."),
    };
    let page = match query_value(ctx, "page").filter(|value| !value.trim().is_empty()) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| "Page must be a positive integer.")?,
        None => 1,
    };
    if page == 0 || page > NEWSLETTER_DELIVERY_MAX_PAGE {
        return Err("Page must be between 1 and 1000000.");
    }
    let page_size = match query_value(ctx, "page_size").filter(|value| !value.trim().is_empty()) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| "Page size must be a positive integer.")?,
        None => NEWSLETTER_DELIVERY_PAGE_SIZE,
    };
    if page_size == 0 {
        return Err("Page size must be greater than zero.");
    }

    Ok(NewsletterDeliveryQuery {
        search: search.to_owned(),
        from,
        to_exclusive,
        source: source.to_ascii_lowercase(),
        is_update,
        page,
        page_size: page_size.min(NEWSLETTER_DELIVERY_MAX_PAGE_SIZE),
    })
}

fn newsletter_delivery_match(query: &NewsletterDeliveryQuery) -> Document {
    let mut clauses = Vec::new();
    let mut sent_at = Document::new();
    if let Some(from) = query.from {
        sent_at.insert("$gte", bson::DateTime::from_millis(from.timestamp_millis()));
    }
    if let Some(to) = query.to_exclusive {
        sent_at.insert("$lt", bson::DateTime::from_millis(to.timestamp_millis()));
    }
    if !sent_at.is_empty() {
        clauses.push(doc! {"sent_at": sent_at});
    }
    if !query.source.is_empty() {
        clauses.push(doc! {
            "$or": [
                {"source_provider": &query.source},
                {"source_collection": &query.source},
            ]
        });
    }
    if let Some(is_update) = query.is_update {
        if is_update {
            clauses.push(doc! {"is_update": true});
        } else {
            clauses.push(doc! {
                "$or": [
                    {"is_update": false},
                    {"is_update": {"$exists": false}},
                ]
            });
        }
    }
    match clauses.len() {
        0 => doc! {},
        1 => clauses.pop().unwrap(),
        _ => doc! {
            "$and": Bson::Array(clauses.into_iter().map(Bson::Document).collect())
        },
    }
}

fn newsletter_delivery_pipeline(query: &NewsletterDeliveryQuery) -> Vec<Document> {
    let mut pipeline = vec![
        doc! {"$match": newsletter_delivery_match(query)},
        doc! {"$sort": {"sent_at": -1, "_id": -1}},
        doc! {
            "$lookup": {
                "from": "sub_account",
                "let": {
                    "subscription_id": {
                        "$convert": {
                            "input": "$subscription_id",
                            "to": "objectId",
                            "onError": Bson::Null,
                            "onNull": Bson::Null,
                        }
                    }
                },
                "pipeline": [
                    {"$match": {"$expr": {"$eq": ["$_id", "$$subscription_id"]}}},
                    {"$project": {"username": 1, "organization": 1, "team": 1}},
                ],
                "as": "_account",
            }
        },
        doc! {
            "$unwind": {
                "path": "$_account",
                "preserveNullAndEmptyArrays": true,
            }
        },
    ];

    if !query.search.is_empty() {
        let pattern = regex::escape(&query.search);
        let conditions = [
            doc! {"email": {"$regex": &pattern, "$options": "i"}},
            doc! {"title": {"$regex": &pattern, "$options": "i"}},
            doc! {"subject": {"$regex": &pattern, "$options": "i"}},
            doc! {"_account.username": {"$regex": &pattern, "$options": "i"}},
            doc! {"_account.organization": {"$regex": &pattern, "$options": "i"}},
            doc! {"_account.team": {"$regex": &pattern, "$options": "i"}},
        ]
        .into_iter()
        .map(Bson::Document)
        .collect();
        pipeline.push(doc! {
            "$match": {"$or": Bson::Array(conditions)}
        });
    }

    let skip = query
        .page
        .saturating_sub(1)
        .saturating_mul(query.page_size)
        .min(i64::MAX as u64) as i64;
    pipeline.push(doc! {
        "$facet": {
            "data": [
                {"$skip": skip},
                {"$limit": query.page_size as i64},
                {"$project": {
                    "_id": 1,
                    "subscription_id": 1,
                    "email": 1,
                    "sent_at": 1,
                    "source_provider": 1,
                    "source_collection": 1,
                    "selection_id": 1,
                    "title": 1,
                    "subject": 1,
                    "is_update": 1,
                    "account": {"$ifNull": ["$_account", "$account"]},
                }},
            ],
            "summary": [
                {"$group": {
                    "_id": Bson::Null,
                    "total": {"$sum": 1},
                    "latest_sent_at": {"$max": "$sent_at"},
                }},
            ],
        }
    });
    pipeline
}

fn newsletter_delivery_total(summary: Option<&Document>) -> u64 {
    summary
        .and_then(|summary| summary.get_i64("total").ok())
        .and_then(|total| u64::try_from(total).ok())
        .or_else(|| {
            summary
                .and_then(|summary| summary.get_i32("total").ok())
                .and_then(|total| u64::try_from(total).ok())
        })
        .unwrap_or(0)
}

fn delivery_bson_string(document: &Document, key: &str) -> String {
    match document.get(key) {
        Some(Bson::String(value)) => value.clone(),
        Some(Bson::ObjectId(value)) => value.to_hex(),
        _ => String::new(),
    }
}

async fn newsletter_delivery_history(
    state: &AppState,
    query: &NewsletterDeliveryQuery,
) -> Result<Value, mongodb::error::Error> {
    let mut cursor = db::collection(&state.web, "newsletter_deliveries")
        .aggregate(newsletter_delivery_pipeline(query))
        .await?;
    let facet = cursor.try_next().await?.unwrap_or_default();
    let summary = facet
        .get_array("summary")
        .ok()
        .and_then(|rows| rows.first())
        .and_then(Bson::as_document);
    let total = newsletter_delivery_total(summary);
    let latest_sent_at = summary
        .and_then(|summary| summary.get_datetime("latest_sent_at").ok())
        .map(|value| db::bson_json(&doc! {"sent_at": value})["sent_at"].clone())
        .unwrap_or(Value::Null);
    let mut rows = Vec::new();
    for value in facet.get_array("data").cloned().unwrap_or_default() {
        let Bson::Document(delivery) = value else {
            continue;
        };
        let delivery_json = db::bson_json(&delivery);
        let source = {
            let provider = db::string(&delivery, "source_provider");
            if provider.is_empty() {
                db::string(&delivery, "source_collection")
            } else {
                provider
            }
        };
        let selection_id = db::string(&delivery, "selection_id");
        let title = db::string(&delivery, "title");
        let subject = {
            let value = db::string(&delivery, "subject");
            if value.is_empty() {
                title.clone()
            } else {
                value
            }
        };
        let account = delivery
            .get_document("account")
            .ok()
            .cloned()
            .unwrap_or_default();
        let username = db::string(&account, "username");
        let organization = account
            .get_str("organization")
            .or_else(|_| account.get_str("team"))
            .unwrap_or("");
        let source_label = crate::source_categories::display_name(&source);
        let mut row = json!({
            "subscription_id": delivery_bson_string(&delivery, "subscription_id"),
            "account": if username.is_empty() { organization } else { username.as_str() },
            "organization": organization,
            "recipient": db::string(&delivery, "email"),
            "sent_at": delivery_json.get("sent_at").cloned().unwrap_or(Value::Null),
            "source": source.clone(),
            "source_label": source_label,
            "selection_id": selection_id.clone(),
            "title": title,
            "subject": subject,
            "is_update": delivery.get_bool("is_update").unwrap_or(false),
        });
        if !source.is_empty() && !selection_id.is_empty() {
            row["preview_url"] = json!(reviews::preview_url(&source, &selection_id));
        }
        rows.push(row);
    }
    let sources = crate::subscriptions::source_providers(state)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|source| {
            json!({
                "id": source.clone(),
                "label": crate::source_categories::display_name(&source),
            })
        })
        .collect::<Vec<_>>();
    let has_next = query.page.saturating_mul(query.page_size) < total;
    Ok(json!({
        "data": rows,
        "pagination": {
            "page": query.page,
            "page_size": query.page_size,
            "total": total,
            "has_previous": query.page > 1,
            "has_next": has_next,
        },
        "summary": {
            "total": total,
            "latest_sent_at": latest_sent_at,
        },
        "sources": sources,
    }))
}

fn source_scrape_count_rows(providers: Vec<String>, counts: &HashMap<String, u64>) -> Vec<Value> {
    providers
        .into_iter()
        .map(|provider| {
            json!({
                "id": provider,
                "label": crate::source_categories::display_name(&provider),
                "count": counts.get(&provider).copied().unwrap_or(0),
            })
        })
        .collect()
}

async fn source_scrape_counts_today(state: &AppState) -> Result<Value, String> {
    let providers = crate::subscriptions::source_providers(state).await?;
    let now = Utc::now();
    let (today, start, end) = hkt_today_bounds(now);
    let collection = db::collection(&state.vuln, &state.cfg.vulnerabilities_collection);
    let mut cursor = collection
        .aggregate([
            doc! {
                "$match": {
                    "observed_at": {
                        "$gte": bson::DateTime::from_millis(start.timestamp_millis()),
                        "$lt": bson::DateTime::from_millis(end.timestamp_millis()),
                    },
                    "source.provider": {"$type": "string", "$ne": ""},
                }
            },
            doc! {
                "$group": {
                    "_id": "$source.provider",
                    "count": {"$sum": 1},
                }
            },
        ])
        .await
        .map_err(|error| {
            tracing::error!(%error, "Unable to count today's scraped records by source");
            "Unable to load today's source counts.".to_owned()
        })?;
    let mut counts = HashMap::new();
    while let Some(row) = cursor.try_next().await.map_err(|error| {
        tracing::error!(%error, "Unable to read today's scraped record counts");
        "Unable to load today's source counts.".to_owned()
    })? {
        let provider = db::string(&row, "_id");
        let count = row
            .get_i64("count")
            .ok()
            .and_then(|value| u64::try_from(value).ok())
            .or_else(|| {
                row.get_i32("count")
                    .ok()
                    .and_then(|value| u64::try_from(value).ok())
            })
            .unwrap_or(0);
        if !provider.is_empty() {
            counts.insert(provider, count);
        }
    }
    Ok(json!({
        "date_hkt": today.format("%Y-%m-%d").to_string(),
        "refreshed_at": now.to_rfc3339(),
        "sources": source_scrape_count_rows(providers, &counts),
    }))
}

pub async fn ensure_delivery_indexes(state: &AppState) -> Result<(), mongodb::error::Error> {
    let collection = db::collection(&state.web, "newsletter_deliveries");
    for (keys, name) in [
        (
            doc! {"sent_at": -1, "_id": -1},
            "newsletter_delivery_sent_at",
        ),
        (
            doc! {"email": 1, "sent_at": -1, "_id": -1},
            "newsletter_delivery_email_sent_at",
        ),
        (
            doc! {"source_provider": 1, "sent_at": -1, "_id": -1},
            "newsletter_delivery_provider_sent_at",
        ),
        (
            doc! {"source_collection": 1, "sent_at": -1, "_id": -1},
            "newsletter_delivery_collection_sent_at",
        ),
    ] {
        collection
            .create_index(
                IndexModel::builder()
                    .keys(keys)
                    .options(IndexOptions::builder().name(Some(name.to_owned())).build())
                    .build(),
            )
            .await?;
    }
    Ok(())
}

async fn latest(state: &AppState) -> Vec<Value> {
    let mut rows = Vec::new();
    let collection = db::collection(&state.vuln, &state.cfg.vulnerabilities_collection);
    let Ok(mut cursor) = collection
        .aggregate([
            doc! {"$match":{"source.provider":{"$type":"string","$ne":""}}},
            doc! {"$sort":{"observed_at":-1,"_id":-1}},
            doc! {"$group":{"_id":"$source.provider","document":{"$first":"$$ROOT"}}},
            doc! {"$sort":{"_id":1}},
        ])
        .await
    else {
        return rows;
    };
    while let Ok(Some(group)) = cursor.try_next().await {
        let source = db::string(&group, "_id");
        let Ok(document) = group.get_document("document") else {
            continue;
        };
        let id = db::id_string(&document);
        let timestamp = document
            .get("observed_at")
            .map(|v| format!("{v:?}"))
            .unwrap_or_default();
        let source_url = canonical_source_url(&document);
        rows.push(json!({"source_collection":source,"review_collections":[state.cfg.vulnerabilities_collection],"selection_id":id,"source_timestamp":timestamp,"source_url":source_url}));
    }
    rows
}
async fn health(state: &AppState, ctx: &ReqCtx) -> Value {
    let now = Utc::now();
    let monthly = monthly_record_reset(state);
    let heartbeat = db::find_one(
        &state.web,
        "scheduler_health",
        doc! {"_id":"email_scheduler"},
    )
    .await
    .ok()
    .flatten();
    let last = heartbeat
        .as_ref()
        .and_then(|v| v.get_datetime("last_tick_at").ok());
    let alive = last
        .is_some_and(|t| bson::DateTime::now().timestamp_millis() - t.timestamp_millis() < 120000);
    let filter = if ctx.is_top_admin(state) {
        doc! {}
    } else {
        doc! {"managed_by_user_id":ctx.user_id()}
    };
    let subs = db::find_many(&state.web, "sub_account", filter.clone(), 5000)
        .await
        .unwrap_or_default();
    let zimbra_status = json!({
        "base_url": state.cfg.zimbra_base_url,
        "folder": state.cfg.zimbra_folder_name,
        "direct_delivery": false,
        "smtp_delivery": true
    });
    let mut reports = Vec::new();
    let mut newsletters = Vec::new();
    for item in subs {
        let value = db::bson_json(&item);
        let emails = value["emails"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![value["email"].clone()]);
        let email = emails
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let report = &value["report_profile"];
        let newsletter = &value["newsletter_profile"];
        let organization = value
            .get("organization")
            .and_then(Value::as_str)
            .filter(|organization| !organization.trim().is_empty())
            .or_else(|| {
                value
                    .get("team")
                    .and_then(Value::as_str)
                    .filter(|team| !team.trim().is_empty())
            })
            .unwrap_or("");
        let since = records_since(&item, now, monthly);
        let delivery_filter = displayed_delivery_filter(&item, since);
        let latest_delivery = db::find_sorted(
            &state.web,
            "newsletter_deliveries",
            delivery_filter.clone(),
            doc! {"sent_at": -1},
            1,
        )
        .await
        .ok()
        .and_then(|mut rows| rows.pop());
        let total_delivered = db::collection(&state.web, "newsletter_deliveries")
            .count_documents(delivery_filter)
            .await
            .unwrap_or(0);
        let latest_delivery = latest_delivery.map(|delivery| {
            let delivery_json = db::bson_json(&delivery);
            let source = db::string(&delivery, "source_collection");
            let selection_id = db::string(&delivery, "selection_id");
            let mut row = json!({
                "sent_at": delivery_json.get("sent_at").cloned().unwrap_or(Value::Null),
                "email": db::string(&delivery, "email"),
                "source_collection": source,
                "selection_id": selection_id,
                "title": db::string(&delivery, "title"),
            });
            if !source.is_empty() && !selection_id.is_empty() {
                row["preview_url"] = json!(reviews::preview_url(&source, &selection_id));
            }
            row
        });
        reports.push(json!({"username":value["username"],"emails":emails,"email":email,"organization":organization,"enabled":report["enabled"],"schedule_enabled":report["schedule_enabled"],"cron_expression":crate::cron_schedule::expression(report),"generation_mode":report["generation_mode"],"report_language":report["report_language"],"next_run_at":report["next_run_at"],"due":false,"last_run_at":report["last_run_at"],"last_error":report["last_error"],"last_job_id":report["last_job_id"],"last_match_count":report["last_match_count"],"delivery":{}}));
        newsletters.push(json!({"subscription_id":db::id_string(&item),"username":value["username"],"emails":emails,"email":email,"organization":organization,"enabled":newsletter["enabled"],"delivery_cursor":newsletter["delivery_cursor"],"cve_delivery_cutoff":newsletter["cve_delivery_cutoff"],"records_since":since.map(|(value, _)| value.to_rfc3339()),"last_error":newsletter["last_error"],"last_error_at":newsletter["last_error_at"],"last_success_at":newsletter["last_success_at"],"total_delivered":total_delivered,"by_collection":[],"latest_delivery":latest_delivery.unwrap_or(Value::Null)}));
    }
    json!({"generated_at":now.to_rfc3339(),"scheduler":{"alive":alive,"last_tick_at":last.map(|v|v.to_string()).unwrap_or_default(),"hostname":heartbeat.as_ref().map(|v|db::string(v,"hostname")).unwrap_or_default(),"pid":heartbeat.as_ref().and_then(|v|v.get_i64("pid").ok()),"retention":heartbeat.as_ref().and_then(|v|v.get_document("retention").ok()).map(db::bson_json).unwrap_or(json!({})),"zimbra":zimbra_status},"newsletter_records":{"monthly_reset_enabled":monthly,"next_reset_at":monthly.then(|| record_month(now).1.to_rfc3339()),"timezone":"Asia/Hong_Kong"},"reports":reports,"newsletters":newsletters})
}
pub async fn handle(state: &AppState, ctx: &ReqCtx) -> Option<Response> {
    if ctx.path == "/api/operations/failover" {
        return Some(failover::handle(state, ctx).await);
    }
    if ctx.path == "/api/operations/maintenance-alerts" {
        return Some(maintenance_alerts::handle(state, ctx).await);
    }
    if ctx.path == "/api/operations/newsletter-records/reset" && ctx.method == Method::POST {
        if !ctx.is_top_admin(state) {
            return Some(view::error(
                StatusCode::FORBIDDEN,
                "Administrator access required.",
            ));
        }
        let filter = match record_reset_scope(&ctx.json) {
            Ok(filter) => filter,
            Err(error) => return Some(view::error(StatusCode::BAD_REQUEST, error)),
        };
        let now = bson::DateTime::now();
        let mut reset = doc! {"newsletter_records_reset_at":now};
        if let Some(actor) = ctx.user_id() {
            reset.insert("newsletter_records_reset_by", actor);
        }
        let result = db::collection(&state.web, "sub_account")
            .update_many(filter, doc! {"$set":reset})
            .await;
        return Some(match result {
            Ok(result)
                if result.matched_count == 0 && ctx.json.get("subscription_id").is_some() =>
            {
                view::error(StatusCode::NOT_FOUND, "Newsletter subscription not found.")
            }
            Ok(result) => view::json_response(
                StatusCode::OK,
                json!({
                    "reset_count":result.matched_count,"reset_at":now,
                }),
            ),
            Err(error) => {
                tracing::error!(%error, "Unable to reset newsletter records");
                view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to reset newsletter records.",
                )
            }
        });
    }
    if ctx.path == "/operations" && ctx.method == Method::GET {
        return Some(render(
            state,
            ctx,
            "operations/index.html",
            json!({
                "failover_enabled": failover::enabled(),
                "maintenance_alerts_enabled": maintenance_alerts::enabled(state),
            }),
        ));
    }
    if ctx.path == "/api/operations/newsletter-deliveries" && ctx.method == Method::GET {
        let query = match parse_newsletter_delivery_query(ctx) {
            Ok(query) => query,
            Err(error) => return Some(view::error(StatusCode::BAD_REQUEST, error)),
        };
        return Some(match newsletter_delivery_history(state, &query).await {
            Ok(data) => view::json_response(StatusCode::OK, data),
            Err(error) => {
                tracing::error!(%error, "Unable to load newsletter delivery history");
                view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to load newsletter delivery history.",
                )
            }
        });
    }
    if ctx.path == "/api/operations/news-scrape-counts" && ctx.method == Method::GET {
        return Some(match source_scrape_counts_today(state).await {
            Ok(data) => view::json_response(StatusCode::OK, data),
            Err(error) => {
                tracing::error!(%error, "Unable to load today's source scrape counts");
                view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to load today's source counts.",
                )
            }
        });
    }
    if ctx.path == "/api/operations/health" && ctx.method == Method::GET {
        return Some(view::json_response(
            StatusCode::OK,
            health(state, ctx).await,
        ));
    }
    if ctx.path == "/api/operations/newsletter-templates" && ctx.method == Method::GET {
        return Some(view::json_response(
            StatusCode::OK,
            json!({"data":latest(state).await}),
        ));
    }
    if ctx.path == "/api/operations/source-list" && ctx.method == Method::GET {
        let data = latest(state)
            .await
            .into_iter()
            .filter_map(|row| {
                let collection = row["source_collection"].as_str()?.to_owned();
                let url = row["source_url"].as_str()?.trim();
                (!url.is_empty()).then(|| json!({"collection":collection,"url":url}))
            })
            .collect::<Vec<_>>();
        return Some(view::json_response(StatusCode::OK, json!({"data":data})));
    }
    if ctx.path == "/api/operations/newsletter-editor" && ctx.method == Method::GET {
        let config = newsletters::template_config(state).await;
        let mut rows = Vec::new();
        let mut samples = latest(state).await;
        if let Ok(providers) = crate::subscriptions::source_providers(state).await {
            for provider in providers {
                if !samples
                    .iter()
                    .any(|row| row["source_collection"] == provider)
                {
                    samples.push(json!({"source_collection":provider,"selection_id":""}));
                }
            }
        }
        for row in samples {
            let source = row["source_collection"].as_str().unwrap_or("");
            let fields = crate::newsletter_normalizer::field_order(source, &config);
            let mut item = row.clone();
            item["label"] = json!(crate::source_categories::display_name(source));
            item["category"] = json!(crate::source_categories::category(source));
            item["fields"] = json!(fields);
            item["field_catalog"] = json!(field_catalog());
            rows.push(item)
        }
        return Some(view::json_response(
            StatusCode::OK,
            json!({"data":{"common":config["common"],"sources":rows,"field_catalog":field_catalog()}}),
        ));
    }
    if ctx.path == "/api/operations/newsletter-editor" && ctx.method == Method::PUT {
        let common = ctx
            .json
            .get("common")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or(json!({}));
        let sources = ctx
            .json
            .get("sources")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or(json!({}));
        let config = json!({"common":common,"sources":sources});
        let mut document = db::json_doc(&config).unwrap_or_default();
        document.insert("updated_at", bson::DateTime::now());
        let coll = db::collection(&state.web, "newsletter_template_config");
        return Some(
            match coll
                .update_one(doc! {"_id":"newsletter_default"}, doc! {"$set":document})
                .upsert(true)
                .await
            {
                Ok(_) => view::json_response(StatusCode::OK, json!({"data":config})),
                Err(_) => view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to save email templates.",
                ),
            },
        );
    }
    if ctx.path == "/api/operations/newsletter-editor/preview" && ctx.method == Method::POST {
        let source = ctx.field("source_collection");
        let id = ctx.field("selection_id");
        if source.is_empty() || id.is_empty() {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "A source record is required for preview.",
            ));
        }
        let Some(document) = reviews::resolve(state, &source, &id).await else {
            return Some(view::error(
                StatusCode::NOT_FOUND,
                "Newsletter source document not found.",
            ));
        };
        let source = reviews::document_source(&document);
        let config = match ctx.json.get("config").filter(|config| !config.is_null()) {
            Some(config) => config.clone(),
            None => newsletters::template_config(state).await,
        };
        let newsletter = newsletters::normalize(&db::news_json(&document), &source, &config);
        let html = match newsletters::render_html(state, &source, &newsletter) {
            Ok(html) => html,
            Err(error) => {
                tracing::error!(%source, %id, %error, "Unable to render newsletter editor preview");
                return Some(view::error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Unable to render the newsletter preview.",
                ));
            }
        };
        return Some(view::json_response(
            StatusCode::OK,
            json!({"html":html,"subject":newsletter["subject"]}),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
    async fn nvd_editor_preview_and_generated_email_use_the_same_saved_template() {
        use crate::reviews::search_tests::{report_request, test_state};
        use axum::body::to_bytes;
        use std::sync::Arc;

        let state = test_state().await;
        let id = "nvd:2026-12345";
        db::collection(&state.vuln, "news")
            .insert_one(doc! {
                "_id":id, "title":"Example NVD advisory", "severity":"High",
                "source":{"provider":"nvd"},
                "observed_at":bson::DateTime::now(), "published_at":"2026-11-12T06:00:00Z",
                "details":{
                    "description":"Example advisory description.",
                    "reference_links":["https://example.test/reference"],
                    "vuln_status":"Analyzed",
                },
            })
            .await
            .unwrap();

        let editor = "/api/operations/newsletter-editor";
        let preview = "/api/operations/newsletter-editor/preview";
        let call = async |method, path: &str, payload| {
            let ctx = report_request(&state, method, path, payload);
            let response = handle(&state, &ctx).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        };

        let (status, form) = call(Method::GET, editor, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            form["data"]["sources"][0]["fields"],
            json!(crate::newsletter_normalizer::default_fields("nvd"))
        );
        let sample = json!({"source_collection":"nvd","selection_id":id});
        let (status, default_preview) = call(Method::POST, preview, sample.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            default_preview["subject"],
            "Security newsletter: CVE-2026-12345"
        );
        assert!(
            default_preview["html"]
                .as_str()
                .unwrap()
                .contains("CVE-2026-12345</li>")
        );

        let config = json!({
            "common":{
                "subject":"{{source_collection}} bulletin — {{title}}",
                "extra":"<p>Fixture <strong>editor note</strong></p>\nKeep <mark>this text</mark>",
                "footer":"Editor footer\nSecond line",
            },
            "sources":{"nvd":{"fields":["references","overview","references","unknown"]}},
        });
        let mut unsaved = sample.clone();
        unsaved["config"] = config.clone();
        let (status, edited) = call(Method::POST, preview, unsaved).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(edited["subject"], "nvd bulletin — CVE-2026-12345");
        let html = edited["html"].as_str().unwrap();
        assert!(html.contains("<strong>editor note</strong>"));
        assert!(html.contains("Keep &lt;mark&gt;this text&lt;/mark&gt;"));
        assert!(html.contains("Editor footer<br>\nSecond line"));
        assert!(html.contains("NVD Security Advisory") && html.contains("2026-11-12"));
        assert!(html.contains("Analyzed"));
        assert!(
            html.find("example.test").unwrap()
                < html.find("Example advisory description.").unwrap()
        );
        assert!(!html.contains("<h1>") && !html.contains("Severity:") && !html.contains("CVEs:"));

        assert_eq!(call(Method::PUT, editor, config).await.0, StatusCode::OK);
        let (status, form) = call(Method::GET, editor, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            form["data"]["sources"][0]["fields"],
            json!(["references", "overview"])
        );
        let (status, saved) = call(Method::POST, preview, sample.clone()).await;
        assert_eq!((status, saved), (StatusCode::OK, edited.clone()));
        let response = newsletters::preview(&state, "nvd", id, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), edited["html"].as_str().unwrap().as_bytes());

        let mut broken = state.clone();
        broken.templates = Arc::new(minijinja::Environment::new());
        let ctx = report_request(&state, Method::POST, preview, sample);
        let response = handle(&broken, &ctx).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        state.web.drop().await.unwrap();
    }

    fn utc(value: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(value)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn delivery_context(query: &[(&str, &str)]) -> ReqCtx {
        use axum::http::HeaderMap;
        use std::collections::HashMap;
        ReqCtx {
            method: Method::GET,
            path: "/api/operations/newsletter-deliveries".into(),
            query: query
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            headers: HeaderMap::new(),
            body: Vec::new(),
            json: Value::Null,
            form: HashMap::new(),
            user: None,
        }
    }

    #[test]
    fn newsletter_delivery_dates_are_inclusive_hong_kong_days() {
        let context = delivery_context(&[
            ("from", "2026-06-01"),
            ("to", "2026-06-01"),
            ("page", "2"),
            ("page_size", "500"),
        ]);
        let query = parse_newsletter_delivery_query(&context).unwrap();
        assert_eq!(query.from, Some(utc("2026-05-31T16:00:00Z")));
        assert_eq!(query.to_exclusive, Some(utc("2026-06-01T16:00:00Z")));
        assert_eq!(query.page, 2);
        assert_eq!(query.page_size, NEWSLETTER_DELIVERY_MAX_PAGE_SIZE);
    }

    #[test]
    fn scraped_record_counts_use_hong_kong_calendar_day_boundaries() {
        let (today, start, end) = hkt_today_bounds(utc("2026-06-01T15:59:59.999Z"));
        assert_eq!(today.to_string(), "2026-06-01");
        assert_eq!(start, utc("2026-05-31T16:00:00Z"));
        assert_eq!(end, utc("2026-06-01T16:00:00Z"));

        let (next_day, next_start, _) = hkt_today_bounds(utc("2026-06-01T16:00:00Z"));
        assert_eq!(next_day.to_string(), "2026-06-02");
        assert_eq!(next_start, end);
    }

    #[test]
    fn scraped_record_counts_include_zero_count_catalog_sources() {
        let providers = vec!["cve".to_owned(), "hkcert".to_owned()];
        let counts = HashMap::from([("cve".to_owned(), 7)]);
        let rows = source_scrape_count_rows(providers, &counts);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["id"], "cve");
        assert_eq!(rows[0]["count"], 7);
        assert_eq!(rows[1]["id"], "hkcert");
        assert_eq!(rows[1]["count"], 0);
    }

    #[test]
    fn newsletter_delivery_query_rejects_invalid_dates_and_page_values() {
        for query in [
            delivery_context(&[("from", "2026-02-30")]),
            delivery_context(&[("from", "2026-06-02"), ("to", "2026-06-01")]),
            delivery_context(&[("page", "0")]),
            delivery_context(&[("page_size", "not-a-number")]),
            delivery_context(&[("change", "failed")]),
        ] {
            assert!(parse_newsletter_delivery_query(&query).is_err());
        }
    }

    #[test]
    fn records_roll_over_at_hong_kong_midnight_including_new_year_and_leap_year() {
        let before = record_month(utc("2026-11-30T15:59:59.999Z"));
        assert_eq!(before.0, utc("2026-10-31T16:00:00Z"));
        assert_eq!(before.1, utc("2026-11-30T16:00:00Z"));
        let after = record_month(utc("2026-11-30T16:00:00Z"));
        assert_eq!(after.0, before.1);
        assert_eq!(after.1, utc("2026-12-31T16:00:00Z"));
        let january = record_month(utc("2026-12-31T16:00:00Z"));
        assert_eq!(january.1, utc("2027-01-31T16:00:00Z"));
        let leap = record_month(utc("2024-02-29T00:00:00Z"));
        assert_eq!(leap.0, utc("2024-01-31T16:00:00Z"));
        assert_eq!(leap.1, utc("2024-02-29T16:00:00Z"));
    }

    #[test]
    fn manual_reset_hides_equal_timestamps_and_older_resets_yield_to_a_new_month() {
        let now = utc("2026-11-13T09:30:00Z");
        let mut sub = doc! {};
        assert_eq!(
            records_since(&sub, now, true),
            Some((utc("2026-10-31T16:00:00Z"), true))
        );
        assert_eq!(records_since(&sub, now, false), None);
        sub.insert(
            "newsletter_records_reset_at",
            bson::DateTime::from_millis(now.timestamp_millis()),
        );
        assert_eq!(records_since(&sub, now, true), Some((now, false)));
        assert_eq!(records_since(&sub, now, false), Some((now, false)));
        assert_eq!(
            records_since(&sub, utc("2026-11-30T16:00:00Z"), true),
            Some((utc("2026-11-30T16:00:00Z"), true))
        );
    }

    #[test]
    fn reset_requires_an_explicit_single_subscription_or_all_scope() {
        let id = bson::oid::ObjectId::new();
        assert_eq!(
            record_reset_scope(&json!({"subscription_id":id.to_hex()}))
                .unwrap()
                .get_object_id("_id")
                .unwrap(),
            id
        );
        assert!(record_reset_scope(&json!({"all":true})).is_ok());
        for value in [
            json!(null),
            json!({}),
            json!({"all":false}),
            json!({"all":"true"}),
            json!({"subscription_id":"invalid"}),
            json!({"all":true,"subscription_id":id.to_hex()}),
            json!({"all":true,"skip_queued":true}),
        ] {
            assert!(
                record_reset_scope(&value).is_err(),
                "Unexpected reset scope: {value}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires NEWSLETTER_RECORDS_TEST_MONGO_URI for a disposable database"]
    async fn display_reset_preserves_delivery_queues_receipts_and_other_subscriptions() {
        use axum::http::HeaderMap;
        use std::{collections::HashMap, path::PathBuf, sync::Arc};
        let uri = std::env::var("NEWSLETTER_RECORDS_TEST_MONGO_URI").unwrap();
        let client = mongodb::Client::with_uri_str(&uri).await.unwrap();
        let database = client.database(&format!(
            "newsletter_records_test_{}",
            bson::oid::ObjectId::new()
        ));
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let state = AppState {
            vendor_filter: None,
            cfg: crate::config::Config {
                root: root.clone(),
                file: json!({}),
                mongo_uri: uri,
                web_database: database.name().into(),
                vulnerabilities_database: database.name().into(),
                vulnerabilities_collection: "test_news".into(),
                secret: "test".into(),
                bootstrap_username: "admin".into(),
                bootstrap_password: String::new(),
                zimbra_base_url: String::new(),
                zimbra_folder_name: "news".into(),
                zimbra_timeout_seconds: 1,
                zimbra_verify_tls: true,
                zimbra_credential_key: String::new(),
                account_collection: "accounts".into(),
                newsletter_root: root.join("newsletters"),
                port: 0,
            },
            web: database.clone(),
            vuln: database.clone(),
            templates: Arc::new(crate::view::environment(&root)),
            http: reqwest::Client::new(),
        };
        assert!(monthly_record_reset(&state));
        let admin_id = bson::oid::ObjectId::new();
        let id = bson::oid::ObjectId::new();
        let other_id = bson::oid::ObjectId::new();
        let profile = doc! {"enabled":true,"delivery_cursor":"2026-11-13T07:18:31.474+00:00","filters_hash":"existing","filters":{"sources":["govcert"]}};
        let report = doc! {"enabled":true,"schedule_enabled":true};
        let subscriptions = db::collection(&database, "sub_account");
        subscriptions
            .insert_many([
                doc! {"_id":id,"newsletter_profile":&profile,"report_profile":&report},
                doc! {"_id":other_id,"newsletter_profile":&profile},
            ])
            .await
            .unwrap();
        let receipts = db::collection(&database, "newsletter_deliveries");
        let now = Utc::now();
        let old = record_month(now).0 - chrono::Duration::milliseconds(1);
        let make_receipt = |sub, sent: DateTime<Utc>| doc! {"subscription_id":sub,"sent_at":bson::DateTime::from_millis(sent.timestamp_millis()),"source_collection":"govcert","selection_id":"govcert:1"};
        receipts
            .insert_many([
                make_receipt(Bson::ObjectId(id), old),
                make_receipt(Bson::ObjectId(id), record_month(now).0),
                make_receipt(
                    Bson::String(id.to_hex()),
                    now - chrono::Duration::milliseconds(1),
                ),
                make_receipt(Bson::ObjectId(other_id), now),
            ])
            .await
            .unwrap();
        let original = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        let visible = displayed_delivery_filter(&original, records_since(&original, now, true));
        assert_eq!(receipts.count_documents(visible).await.unwrap(), 2);
        let original_other = subscriptions
            .find_one(doc! {"_id":other_id})
            .await
            .unwrap()
            .unwrap();
        let mut ctx = ReqCtx {
            method: Method::POST,
            path: "/api/operations/newsletter-records/reset".into(),
            query: vec![],
            headers: HeaderMap::new(),
            body: vec![],
            json: json!({"subscription_id":id.to_hex()}),
            form: HashMap::new(),
            user: None,
        };
        assert_eq!(
            handle(&state, &ctx).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        ctx.user =
            Some(doc! {"_id":admin_id,"username":"admin","role":"admin","auth_source":"local"});
        assert_eq!(handle(&state, &ctx).await.unwrap().status(), StatusCode::OK);
        let changed = subscriptions
            .find_one(doc! {"_id":id})
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            changed.get_document("newsletter_profile").unwrap(),
            &profile
        );
        assert_eq!(changed.get_document("report_profile").unwrap(), &report);
        assert_eq!(
            subscriptions
                .find_one(doc! {"_id":other_id})
                .await
                .unwrap()
                .unwrap(),
            original_other
        );
        let reset = DateTime::from_timestamp_millis(
            changed
                .get_datetime("newsletter_records_reset_at")
                .unwrap()
                .timestamp_millis(),
        )
        .unwrap();
        // An equal-timestamp receipt remains hidden after reset.
        receipts
            .insert_one(make_receipt(Bson::ObjectId(id), reset))
            .await
            .unwrap();
        let filter = displayed_delivery_filter(&changed, records_since(&changed, Utc::now(), true));
        assert_eq!(receipts.count_documents(filter.clone()).await.unwrap(), 0);
        assert!(receipts.find_one(filter).await.unwrap().is_none());
        assert_eq!(receipts.count_documents(doc! {}).await.unwrap(), 5);
        assert!(receipts.find_one(doc! {"subscription_id":id,"source_collection":"govcert","selection_id":"govcert:1"}).await.unwrap().is_some());
        receipts
            .insert_one(make_receipt(
                Bson::ObjectId(id),
                reset + chrono::Duration::milliseconds(1),
            ))
            .await
            .unwrap();
        assert_eq!(
            receipts
                .count_documents(displayed_delivery_filter(
                    &changed,
                    records_since(&changed, Utc::now(), true)
                ))
                .await
                .unwrap(),
            1
        );
        ctx.json = json!({"all":true});
        assert_eq!(handle(&state, &ctx).await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            subscriptions
                .count_documents(doc! {"newsletter_records_reset_at":{"$exists":true}})
                .await
                .unwrap(),
            2
        );
        ctx.json = json!({"subscription_id":bson::oid::ObjectId::new().to_hex()});
        assert_eq!(
            handle(&state, &ctx).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(receipts.count_documents(doc! {}).await.unwrap(), 6);
        database.drop().await.unwrap();
    }

    #[test]
    fn source_list_uses_the_canonical_source_url_only() {
        let document = doc! {
            "source": {
                "provider": "cve",
                "url": "https://vendor.example/advisories",
                "detail_url": "https://vendor.example/advisories/CVE-2026-1234",
            },
            "details": {
                "references": ["https://tracker.example/CVE-2026-1234"],
            },
        };
        assert_eq!(
            canonical_source_url(&document),
            "https://vendor.example/advisories"
        );
    }
}
