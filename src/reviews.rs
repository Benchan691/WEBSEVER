use crate::{
    AppState, ReqCtx, db, newsletter_normalizer, render,
    source_categories::{self, NEWS_PROVIDERS, is_news},
    vendor_filter_api, vendor_matcher, view,
};
use axum::{
    http::{Method, StatusCode},
    response::Response,
};
use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use futures::TryStreamExt;
use mongodb::bson::{Bson, Document, doc};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

#[cfg(test)]
pub(crate) mod search_tests;

#[cfg(test)]
mod the_hacker_news_tests;

const LEGACY_SOURCES: &[&str] = &[
    "avd",
    "cnvd",
    "cve",
    "github_advisory",
    "hkcert",
    "hpe",
    "huawei_sa",
    "juniper",
    "msrc",
    "nvd",
    "paloalto",
    "qianxin",
    "splunk",
    "zimbra",
];

pub(crate) fn known_source(source: &str) -> bool {
    LEGACY_SOURCES.contains(&source)
}

pub async fn views(state: &AppState) -> Result<Vec<String>, mongodb::error::Error> {
    let name = state.cfg.vulnerabilities_collection.trim();
    let names = state.vuln.list_collection_names().await?;
    Ok(if names.iter().any(|value| value == name) {
        vec![name.to_owned()]
    } else {
        Vec::new()
    })
}

async fn source_options(state: &AppState) -> Vec<String> {
    let collection = db::collection(&state.vuln, &state.cfg.vulnerabilities_collection);
    let mut sources = match collection.distinct("source.provider", doc! {}).await {
        Ok(values) => values
            .into_iter()
            .filter_map(|value| match value {
                Bson::String(source) if !source.trim().is_empty() => Some(source),
                _ => None,
            })
            .collect::<Vec<_>>(),
        Err(error) => {
            tracing::warn!(%error, "Unable to list review sources");
            Vec::new()
        }
    };
    if let Ok(catalog) = crate::subscriptions::source_providers(state).await {
        sources.extend(catalog);
    }
    sources.sort_unstable();
    sources.dedup();
    sources
}

fn canonical_name(state: &AppState, name: &str) -> Option<String> {
    let name = name.trim();
    if name == state.cfg.vulnerabilities_collection {
        return Some(name.to_owned());
    }
    // Accept old links during the cutover, but always query the unified
    // collection and return the new collection name in API responses.
    if name.strip_suffix("_review").is_some_and(known_source) {
        return Some(state.cfg.vulnerabilities_collection.clone());
    }
    None
}

pub(crate) fn valid_collection_name(state: &AppState, name: &str) -> bool {
    canonical_name(state, name).is_some()
}

pub(crate) fn document_source(document: &Document) -> String {
    document
        .get_document("source")
        .ok()
        .and_then(|source| source.get_str("provider").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("unknown")
        .to_owned()
}
pub async fn resolve(state: &AppState, _source_name: &str, id: &str) -> Option<Document> {
    resolve_result(state, id).await.ok().flatten()
}

pub(crate) async fn resolve_result(
    state: &AppState,
    id: &str,
) -> mongodb::error::Result<Option<Document>> {
    if id.trim().is_empty() {
        return Ok(None);
    }
    let collection = state.cfg.vulnerabilities_collection.as_str();
    if let Some(document) = db::find_one(&state.vuln, collection, doc! {"_id": id}).await? {
        return Ok(Some(document));
    }
    let Some(object_id) = db::object_id(id) else {
        return Ok(None);
    };
    db::find_one(&state.vuln, collection, doc! {"_id": object_id}).await
}
fn regex_clause(field: &str, value: &str) -> Bson {
    let mut result = Document::new();
    result.insert(
        field,
        doc! {"$regex": regex::escape(value), "$options": "i"},
    );
    Bson::Document(result)
}

fn parse_review_datetime(value: &str) -> Option<DateTime<Utc>> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Some(parsed.with_timezone(&Utc));
    }
    let hong_kong = FixedOffset::east_opt(8 * 3600)?;
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"]
        .iter()
        .find_map(|format| {
            NaiveDateTime::parse_from_str(value, format)
                .ok()
                .and_then(|parsed| hong_kong.from_local_datetime(&parsed).single())
                .map(|parsed| parsed.with_timezone(&Utc))
        })
}

#[derive(Clone, Copy)]
enum FilterInput<'a> {
    Query(&'a ReqCtx),
    Json(&'a Value),
}

impl<'a> From<&'a ReqCtx> for FilterInput<'a> {
    fn from(ctx: &'a ReqCtx) -> Self {
        if ctx.method == Method::GET {
            Self::Query(ctx)
        } else {
            Self::Json(&ctx.json)
        }
    }
}

impl FilterInput<'_> {
    fn arg(self, key: &str) -> String {
        match self {
            Self::Query(ctx) => ctx.arg(key),
            Self::Json(data) => data
                .get(key)
                .and_then(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| value.as_i64().map(|number| number.to_string()))
                        .or_else(|| value.as_u64().map(|number| number.to_string()))
                        .or_else(|| value.as_bool().map(|value| value.to_string()))
                })
                .unwrap_or_default(),
        }
    }

    fn args(self, key: &str) -> Vec<String> {
        match self {
            Self::Query(ctx) => ctx.args(key),
            Self::Json(data) => match data.get(key) {
                Some(Value::Array(values)) => values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Some(Value::String(value)) if !value.trim().is_empty() => vec![value.clone()],
                _ => Vec::new(),
            },
        }
    }
}

fn optional_vendor_product_filter<'a>(
    input: impl Into<FilterInput<'a>>,
) -> Result<Option<Value>, String> {
    let value = match input.into() {
        FilterInput::Query(ctx) => {
            let raw = ctx.arg("vendor_product_filter");
            if raw.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str::<Value>(&raw)
                    .map_err(|_| "Vendor/product CSV filter is invalid JSON.".to_owned())?
            }
        }
        FilterInput::Json(data) => data
            .get("vendor_product_filter")
            .cloned()
            .unwrap_or(Value::Null),
    };
    vendor_matcher::validate(&value)?;
    Ok((value.get("enabled") == Some(&Value::Bool(true))).then_some(value))
}

fn filter<'a>(input: impl Into<FilterInput<'a>>) -> Result<Document, String> {
    let input = input.into();
    let mut clauses = Vec::<Bson>::new();
    for (arg, fields) in [
        (
            "code",
            &[
                "code",
                "cve",
                "cve_ids",
                "details.cve_id",
                "details.cve_ids",
                "details.cveCode",
                "details.cveId",
            ][..],
        ),
        ("title", &["title"][..]),
        (
            "affected",
            &[
                "affected",
                "affected_products",
                "details.affected",
                "details.affected_products",
                "details.affected_software",
                "details.vulnerable_products",
                "details.products",
                "details.targeted_technologies",
            ][..],
        ),
    ] {
        let value = input.arg(arg);
        if !value.trim().is_empty() {
            clauses.push(Bson::Document(doc! {"$or": fields.iter().map(|field| regex_clause(field, value.trim())).collect::<Vec<_>>() }));
        }
    }
    let search = input.arg("search");
    if !search.trim().is_empty() {
        let fields = [
            "_id",
            "code",
            "cve",
            "cve_code",
            "cve_codes",
            "cve_ids",
            "title",
            "severity",
            "affected",
            "affected_products",
            "description",
            "impacts",
            "recommendation",
            "vendor",
            "product",
            "details.cve_id",
            "details.cve_ids",
            "details.cveCode",
            "details.cveId",
            "details.title",
            "details.advisory_title",
            "details.description",
            "details.descriptions.value",
            "details.summary",
            "details.source_summary",
            "details.content",
            "details.threat_type",
            "details.actors",
            "details.initial_access",
            "details.impact",
            "details.observed_techniques",
            "details.targeted_technologies",
            "details.source_status",
            "details.author",
            "details.categories",
            "details.affected.vendor",
            "details.affected.product",
            "details.affected.packageName",
            "details.affected_products",
            "details.affected_software",
            "details.vulnerable_products",
            "details.products",
            "details.vulnerability_identifiers.cve_id",
            "details.cna.title",
            "details.cna.descriptions.value",
            "details.cna.affected.vendor",
            "details.cna.affected.product",
            "details.containers.cna.title",
            "details.containers.cna.descriptions.value",
            "details.containers.cna.affected.vendor",
            "details.containers.cna.affected.product",
        ];
        clauses.push(Bson::Document(doc! {"$or": search.split_whitespace()
        .flat_map(|term| fields.iter().map(move |field| regex_clause(field, term)))
        .collect::<Vec<_>>() }));
    }
    let statuses = input.args("status");
    if statuses
        .iter()
        .any(|s| !matches!(s.as_str(), "Critical" | "High" | "Medium" | "Low"))
    {
        return Err("Severity must be Critical, High, Medium, or Low.".into());
    }
    let include_unknown = matches!(
        input.arg("include_unknown").to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    );
    let accepted = if statuses.is_empty() && !include_unknown {
        ["Critical", "High", "Medium", "Low"]
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
    } else {
        statuses
    };
    if !accepted.is_empty() {
        let mut severity = accepted
            .iter()
            .map(|value| regex_clause("severity", value))
            .collect::<Vec<_>>();
        // Editorial sources carry no advisory severity rating.
        severity.push(Bson::Document(
            doc! {"source.provider":{"$in":NEWS_PROVIDERS.to_vec()}},
        ));
        if include_unknown {
            severity.extend([
                Bson::Document(doc! {"severity":{"$exists":false}}),
                Bson::Document(doc! {"severity":Bson::Null}),
                Bson::Document(doc! {"severity":""}),
            ]);
        }
        clauses.push(Bson::Document(doc! {"$or": severity}));
    }
    let source = input.arg("source");
    if !source.trim().is_empty() {
        clauses.push(regex_clause("source.provider", source.trim()));
    }
    let source_providers = input
        .args("source_provider")
        .into_iter()
        .map(|source| source.trim().to_owned())
        .filter(|source| !source.is_empty())
        .collect::<Vec<_>>();
    if !source_providers.is_empty() {
        clauses.push(Bson::Document(
            doc! {"source.provider":{"$in":source_providers}},
        ));
    }
    let window = input.arg("time_window");
    let now = Utc::now();
    let hong_kong = FixedOffset::east_opt(8 * 3600).unwrap();
    let bounds = match window.as_str() {
        "" | "all" => None,
        "daily" => {
            let local_now = now.with_timezone(&hong_kong);
            let start = local_now
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .and_then(|value| hong_kong.from_local_datetime(&value).single())
                .map(|value| value.with_timezone(&Utc))
                .expect("midnight is a valid local time");
            Some((start, now))
        }
        "week" => Some((now - chrono::Duration::days(7), now)),
        "24h" => Some((now - chrono::Duration::hours(24), now)),
        "7d" => Some((now - chrono::Duration::days(7), now)),
        "30d" => Some((now - chrono::Duration::days(30), now)),
        "custom" => {
            let start = parse_review_datetime(&input.arg("start"));
            let end = parse_review_datetime(&input.arg("end"));
            if start.is_none_or(|start| end.is_none_or(|end| start >= end)) {
                return Err("Custom scrape time requires a valid start before end.".into());
            }
            Some((start.unwrap(), end.unwrap()))
        }
        _ => return Err("Invalid time window.".into()),
    };
    if let Some((start, end)) = bounds {
        clauses.push(Bson::Document(doc! {"observed_at": {
            "$gte": mongodb::bson::DateTime::from_millis(start.timestamp_millis()),
            "$lt": mongodb::bson::DateTime::from_millis(end.timestamp_millis()),
        }}));
    }
    if clauses.is_empty() {
        Ok(doc! {})
    } else if clauses.len() == 1 {
        Ok(clauses.remove(0).as_document().cloned().unwrap())
    } else {
        Ok(doc! {"$and": clauses})
    }
}
fn flatten(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(flatten).collect::<Vec<_>>().join(" "),
        Value::Object(m) => m.values().map(flatten).collect::<Vec<_>>().join(" "),
        Value::Null => String::new(),
        _ => value.to_string(),
    }
}
fn severity(document: &Document) -> String {
    let value = db::bson_json(document);
    let text = ["severity", "impacts"]
        .iter()
        .filter_map(|key| value.get(*key))
        .map(flatten)
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    for (match_text, label) in [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
    ] {
        if text.contains(match_text) {
            return label.into();
        }
    }
    "Unknown".into()
}
pub(crate) fn cve_id(document: &Document) -> String {
    if is_news(&document_source(document)) {
        // News identifiers are not CVEs, even when their numeric groups resemble one.
        static CVE_ID: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)^CVE-[0-9]{4}-[0-9]{4,}$").unwrap());
        return document
            .get_array("cve_ids")
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Bson::as_str)
            .find(|id| CVE_ID.is_match(id))
            .map(str::to_ascii_uppercase)
            .unwrap_or_default();
    }
    cve_id_from_value(&db::bson_json(document))
}

pub(crate) fn cve_id_from_value(value: &Value) -> String {
    static CVE_IN_TEXT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b(?:CVE-)?(\d{4}-\d{4,})\b").unwrap());
    for key in ["code", "_id", "title", "cve", "cve_ids"] {
        if let Some(v) = value.get(key) {
            if let Some(caps) = CVE_IN_TEXT.captures(&flatten(v)) {
                return format!("CVE-{}", caps.get(1).unwrap().as_str().to_uppercase());
            }
        }
    }
    for key in ["id", "cveId", "cve_id", "cve_ids", "cveCode"] {
        if let Some(v) = value["details"].get(key)
            && let Some(caps) = CVE_IN_TEXT.captures(&flatten(v))
        {
            return format!("CVE-{}", caps.get(1).unwrap().as_str().to_uppercase());
        }
    }
    String::new()
}
fn score(document: &Document) -> (i64, String, String, String) {
    if is_news(&document_source(document)) {
        // A shared sort key keeps unrated articles in their original newest-first order.
        return (0, String::new(), "Unknown".into(), cve_id(document));
    }
    let sev = severity(document);
    let value = db::bson_json(document);
    let details = value.get("details").cloned().unwrap_or(json!({}));
    let kev = [
        value.get("cisa_kev"),
        value.get("kev"),
        details.get("cisa_kev"),
        details.get("kev"),
    ]
    .iter()
    .flatten()
    .any(|v| **v == Value::Bool(true));
    let mut points = match sev.as_str() {
        "Critical" => 45,
        "High" => 35,
        "Medium" => 22,
        "Low" => 10,
        _ => 8,
    };
    if kev {
        points += 25;
    }
    let text = flatten(&value).to_lowercase();
    if ["exploited", "in the wild", "active exploitation", "kev"]
        .iter()
        .any(|term| text.contains(term))
    {
        points += 12;
    } else if ["proof of concept", "poc", "public exploit"]
        .iter()
        .any(|term| text.contains(term))
    {
        points += 6;
    }
    if ["remote code", "ransomware", "internet-facing", "privilege"]
        .iter()
        .any(|term| text.contains(term))
    {
        points += 8;
    }
    let points = points.clamp(0, 100);
    let priority = if kev || points >= 80 || sev == "Critical" {
        "Critical"
    } else if points >= 60 || sev == "High" {
        "High"
    } else if points >= 35 || sev == "Medium" {
        "Medium"
    } else {
        "Low"
    };
    (points, priority.into(), sev, cve_id(document))
}

fn is_blank(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(value)) => value.trim().is_empty(),
        Some(Value::Array(values)) => values.is_empty(),
        Some(Value::Object(values)) => values.is_empty(),
        Some(_) => false,
    }
}

fn text_value(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(value)) => {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        }
        Some(Value::Number(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn unique_join(values: impl IntoIterator<Item = String>) -> Option<String> {
    let mut seen = HashSet::new();
    let values = values
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .filter(|value| seen.insert(value.clone()))
        .collect::<Vec<_>>();
    (!values.is_empty()).then(|| values.join(", "))
}

fn normalized_document(document: &Document) -> Value {
    let mut data = db::news_json(document);
    let provider = data
        .pointer("/source/provider")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let rendered = newsletter_normalizer::normalize(&data, &provider, &json!({}));
    let Some(object) = data.as_object_mut() else {
        return data;
    };
    object.remove("_id");

    let details = object.get("details").cloned().unwrap_or(Value::Null);
    let affected_items = details
        .get("affected")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut vendors = Vec::new();
    let mut products = Vec::new();
    let mut affected = Vec::new();
    for item in &affected_items {
        if let Some(item) = item.as_object() {
            let vendor = text_value(item.get("vendor"));
            let product = text_value(item.get("product"));
            if let Some(value) = vendor.clone() {
                vendors.push(value);
            }
            if let Some(value) = product.clone() {
                products.push(value);
            }
            let combined = [vendor, product]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            if !combined.is_empty() {
                affected.push(combined);
            } else if let Some(package) = text_value(item.get("packageName")) {
                affected.push(package);
            }
        } else if let Some(value) = text_value(Some(item)) {
            affected.push(value);
        }
    }
    if let Some(values) = details.get("affected_products").and_then(Value::as_array) {
        affected.extend(values.iter().filter_map(|value| text_value(Some(value))));
    }

    if is_blank(object.get("description")) {
        let description = details
            .get("descriptions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| text_value(item.get("value").or_else(|| item.get("description"))))
            .collect::<Vec<_>>();
        let description = if description.is_empty() {
            ["description", "summary", "overview"]
                .iter()
                .filter_map(|key| text_value(details.get(*key)))
                .collect::<Vec<_>>()
        } else {
            description
        };
        let description = if description.is_empty() {
            text_value(rendered.get("overview"))
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            description
        };
        if !description.is_empty() {
            object.insert("description".into(), Value::String(description.join("\n")));
        }
    }
    if is_blank(object.get("title"))
        && let Some(title) = text_value(rendered.get("title"))
    {
        object.insert("title".into(), Value::String(title));
    }
    if is_blank(object.get("severity")) {
        let values = rendered
            .get("severity")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|value| text_value(Some(value)))
            .collect::<Vec<_>>();
        if !values.is_empty() {
            object.insert("severity".into(), Value::String(values.join(", ")));
        }
    }
    if is_blank(object.get("vendor")) {
        if let Some(vendor) = unique_join(vendors) {
            object.insert("vendor".into(), Value::String(vendor));
        }
    }
    if is_blank(object.get("product")) {
        if let Some(product) = unique_join(products) {
            object.insert("product".into(), Value::String(product));
        }
    }
    if is_blank(object.get("affected")) {
        if affected.is_empty() {
            affected = rendered
                .get("affected")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|value| text_value(Some(value)))
                .collect();
        }
        let mut seen = HashSet::new();
        affected.retain(|value| seen.insert(value.clone()));
        if !affected.is_empty() {
            object.insert("affected".into(), json!(affected));
        }
    }
    if is_blank(object.get("cve")) {
        let cve = cve_id(document);
        if !cve.is_empty() {
            object.insert("cve".into(), Value::String(cve));
        }
    }
    data
}

pub(crate) fn preview_url(source_name: &str, id: &str) -> String {
    format!(
        "/generated-newsletters/{}/{}/preview",
        urlencoding::encode(source_name),
        urlencoding::encode(id)
    )
}

fn response_row(name: &str, _source_name: &str, document: &Document) -> Value {
    let data = normalized_document(document);
    let selection_id = db::id_string(document);
    let (selection_score, patch_priority, _, _) = score(document);
    let provider = document_source(document);
    json!({"collection":name,"source":provider,"preview_url":preview_url(&provider, &selection_id),"selection_id":selection_id,"document":data,"selection_score":selection_score,"patch_priority":patch_priority})
}
pub(crate) async fn query_rows(
    state: &AppState,
    name: &str,
    filter: Document,
    skip: u64,
    limit: i64,
) -> Result<(u64, Vec<Document>), mongodb::error::Error> {
    let Some(collection) = canonical_name(state, name) else {
        return Ok((0, Vec::new()));
    };
    let collection = db::collection(&state.vuln, &collection);
    let count = collection.count_documents(filter.clone()).await?;
    let mut cursor = collection
        .find(filter)
        .sort(doc! {"observed_at": -1, "_id": -1})
        .skip(skip)
        .limit(limit.max(0))
        .await?;
    let mut rows = Vec::new();
    while let Some(document) = cursor.try_next().await? {
        rows.push(document);
    }
    Ok((count, rows))
}

async fn filtered_rows<T>(
    state: &AppState,
    names: &[String],
    filter: Document,
    vendor_product_filter: Option<&Value>,
    stop_after: Option<usize>,
    mut map: impl FnMut(&str, Document) -> T,
) -> Result<Vec<T>, String> {
    let mut rows = Vec::new();
    for name in names {
        let Some(collection) = canonical_name(state, name) else {
            continue;
        };
        let collection = db::collection(&state.vuln, &collection);
        let mut request = collection
            .find(filter.clone())
            .sort(doc! {"observed_at": -1, "_id": -1});
        if vendor_product_filter.is_none()
            && let Some(limit) = stop_after
        {
            request = request.limit(limit as i64);
        }
        let db_error = |_| "Unable to query the vulnerabilities database.".to_owned();
        let mut cursor = request.await.map_err(db_error)?;
        loop {
            let mut documents = Vec::new();
            while documents.len() < vendor_filter_api::BATCH_SIZE {
                let Some(document) = cursor.try_next().await.map_err(db_error)? else {
                    break;
                };
                documents.push(document);
            }
            if documents.is_empty() {
                break;
            }
            let matches = if let Some(inventory) = vendor_product_filter {
                let values = documents.iter().map(db::bson_json).collect::<Vec<_>>();
                vendor_filter_api::classify_batch(state, inventory, &values).await?
            } else {
                vec![None; documents.len()]
            };
            for (mut document, matched) in documents.into_iter().zip(matches) {
                if vendor_product_filter.is_some() {
                    let Some(matched) = matched else { continue };
                    if db::string(&document, "vendor").trim().is_empty()
                        && let Some(vendor) = matched["matched_vendor"].as_str()
                    {
                        document.insert("vendor", vendor);
                    }
                    if db::string(&document, "product").trim().is_empty()
                        && let Some(product) = matched["matched_product"].as_str()
                    {
                        document.insert("product", product);
                    }
                }
                rows.push(map(name, document));
                if stop_after.is_some_and(|limit| rows.len() >= limit) {
                    return Ok(rows);
                }
            }
        }
    }
    Ok(rows)
}

pub(crate) async fn report_inputs(
    state: &AppState,
    filters: &Value,
    limit: usize,
) -> Result<Vec<Document>, Response> {
    if !filters.is_object() {
        return Err(view::error(
            StatusCode::BAD_REQUEST,
            "Report filters must be an object.",
        ));
    }
    let input = FilterInput::Json(filters);
    let inventory = optional_vendor_product_filter(input)
        .map_err(|message| view::error(StatusCode::BAD_REQUEST, &message))?;
    let query = filter(input).map_err(|message| view::error(StatusCode::BAD_REQUEST, &message))?;
    filtered_rows(
        state,
        std::slice::from_ref(&state.cfg.vulnerabilities_collection),
        query,
        inventory.as_ref(),
        Some(limit),
        |_, mut document| doc! {"record_id": document.remove("_id").unwrap_or(Bson::Null)},
    )
    .await
    .map_err(|error| view::error(StatusCode::SERVICE_UNAVAILABLE, &error))
}

pub async fn handle(state: &AppState, ctx: &ReqCtx) -> Option<Response> {
    if ctx.path == "/reviews" && ctx.method == Method::GET {
        let sources: Vec<_> = source_options(state)
            .await
            .iter()
            .map(|name| {
                json!({
                    "name": name,
                    "label": source_categories::display_name(name),
                    "category": source_categories::category(name),
                })
            })
            .collect();
        return Some(render(
            state,
            ctx,
            "reviews/index.html",
            json!({"sources":sources}),
        ));
    }
    if let Some(name) = ctx.path.strip_prefix("/reviews/") {
        if ctx.method == Method::GET {
            let exists = canonical_name(state, name)
                .is_some_and(|canonical| state.cfg.vulnerabilities_collection == canonical);
            return Some(render(
                state,
                ctx,
                "reviews/collection.html",
                json!({"collection_name":canonical_name(state, name).unwrap_or_else(|| name.to_owned()),"initial_error":if exists {Value::Null}else{json!("News collection not found.")}}),
            ));
        }
    }
    if ctx.path == "/api/reviews/send-email" && ctx.method == Method::POST {
        return Some(crate::newsletters::send_review_email(state, ctx).await);
    }
    if ctx.path == "/api/reviews" && ctx.method == Method::GET {
        let names = match views(state).await {
            Ok(v) => v,
            Err(_) => {
                return Some(view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to connect to the vulnerabilities database.",
                ));
            }
        };
        let mut data = Vec::new();
        for name in names {
            let count = db::collection(&state.vuln, &name)
                .count_documents(doc! {})
                .await
                .unwrap_or(0);
            data.push(json!({"name":name,"source":"news","count":count}));
        }
        return Some(view::json_response(StatusCode::OK, json!({"data":data})));
    }
    if ctx.path == "/api/reviews/search" && matches!(ctx.method, Method::GET | Method::POST) {
        let vendor_product_filter = match optional_vendor_product_filter(ctx) {
            Ok(value) => value,
            Err(error) => return Some(view::error(StatusCode::BAD_REQUEST, &error)),
        };
        let filter = match filter(ctx) {
            Ok(v) => v,
            Err(e) => return Some(view::error(StatusCode::BAD_REQUEST, &e)),
        };
        let names = match views(state).await {
            Ok(names) => names,
            Err(_) => {
                return Some(view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to connect to the vulnerabilities database.",
                ));
            }
        };
        let input = FilterInput::from(ctx);
        let page = input.arg("page").parse::<u64>().unwrap_or(1).max(1);
        let size = input
            .arg("page_size")
            .parse::<u64>()
            .unwrap_or(25)
            .clamp(1, 100);
        let offset = (page - 1).saturating_mul(size);
        let page_result = if vendor_product_filter.is_none() {
            match names.first() {
                Some(name) => query_rows(state, name, filter, offset, size as i64)
                    .await
                    .map_err(|_| "Unable to query the vulnerabilities database.".to_owned())
                    .map(|(total, rows)| {
                        (
                            total,
                            rows.into_iter()
                                .map(|row| (name.clone(), row))
                                .collect::<Vec<_>>(),
                        )
                    }),
                None => Ok((0, Vec::new())),
            }
        } else {
            filtered_rows(
                state,
                &names,
                filter,
                vendor_product_filter.as_ref(),
                None,
                |name, document| (name.to_owned(), document),
            )
            .await
            .map(|rows| {
                (
                    rows.len() as u64,
                    rows.into_iter()
                        .skip(offset as usize)
                        .take(size as usize)
                        .collect::<Vec<_>>(),
                )
            })
        };
        let (total, rows) = match page_result {
            Ok(page) => page,
            Err(error) => {
                return Some(view::error(StatusCode::SERVICE_UNAVAILABLE, &error));
            }
        };
        let data: Vec<Value> = rows
            .into_iter()
            .map(|(name, document)| response_row(&name, "news", &document))
            .collect();
        return Some(view::json_response(
            StatusCode::OK,
            json!({"data":data,"page":page,"page_size":size,"total":total,"pages":((total+size-1)/size).max(1)}),
        ));
    }
    if ctx.path == "/api/reviews/auto-select" && ctx.method == Method::POST {
        let count = ctx.json.get("count").and_then(Value::as_i64).unwrap_or(0);
        if !(1..=500).contains(&count) {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Select between 1 and 500 vulnerability records.",
            ));
        }
        let filter = match filter(ctx) {
            Ok(v) => v,
            Err(e) => return Some(view::error(StatusCode::BAD_REQUEST, &e)),
        };
        let vendor_product_filter = match optional_vendor_product_filter(ctx) {
            Ok(value) => value,
            Err(error) => return Some(view::error(StatusCode::BAD_REQUEST, &error)),
        };
        let names = match views(state).await {
            Ok(names) => names,
            Err(_) => {
                return Some(view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to connect to the vulnerabilities database.",
                ));
            }
        };
        let candidates = match filtered_rows(
            state,
            &names,
            filter,
            vendor_product_filter.as_ref(),
            Some(2001),
            |name, document| (name.to_owned(), document),
        )
        .await
        {
            Ok(documents) => documents,
            Err(error) => {
                return Some(view::error(StatusCode::SERVICE_UNAVAILABLE, &error));
            }
        };
        if candidates.len() > 2000 {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Filter matched too many documents. Narrow your filters and try again.",
            ));
        }
        let matched = candidates.len();
        let mut rows = candidates.into_iter().map(|(name, document)| {
            let (selection_score, patch_priority, severity, cve_id) = score(&document);
            json!({"collection":name,"source":document_source(&document),"selection_id":db::id_string(&document),"selection_score":selection_score,"patch_priority":patch_priority,"severity":severity,"cve_id":cve_id})
        }).collect::<Vec<_>>();
        rows.sort_by(|a, b| {
            b["selection_score"]
                .as_i64()
                .cmp(&a["selection_score"].as_i64())
        });
        let mut seen = HashSet::new();
        let selected: Vec<Value> = rows
            .into_iter()
            .filter(|r| {
                if r["source"].as_str().is_some_and(is_news) {
                    return seen.insert(r["selection_id"].as_str().unwrap_or("").to_owned());
                }
                let id = r["cve_id"].as_str().unwrap_or("");
                !id.is_empty() && seen.insert(id.to_owned())
            })
            .take(count as usize)
            .collect();
        let mut summary = HashMap::from([("Critical", 0), ("High", 0), ("Medium", 0), ("Low", 0)]);
        for row in &selected {
            if let Some(p) = row["patch_priority"].as_str() {
                if let Some(v) = summary.get_mut(p) {
                    *v += 1;
                }
            }
        }
        return Some(view::json_response(
            StatusCode::OK,
            json!({"selections":selected,"summary":summary,"matched":matched,"selected":selected.len()}),
        ));
    }
    if ctx.path == "/api/reviews/export-json" && ctx.method == Method::POST {
        let Some(selections) = ctx.json.get("selections").and_then(Value::as_array) else {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Select at least one document to export.",
            ));
        };
        if selections.is_empty() || selections.len() > 500 {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Export is limited to 500 documents.",
            ));
        }
        let mut documents = Vec::new();
        for selection in selections {
            let name = selection
                .get("collection")
                .and_then(Value::as_str)
                .unwrap_or("");
            let id = selection
                .get("selection_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            if canonical_name(state, name).is_none() {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Invalid review collection.",
                ));
            }
            let Some(document) = resolve(state, name, id).await else {
                return Some(view::error(
                    StatusCode::NOT_FOUND,
                    "Selected document was not found.",
                ));
            };
            documents.push(db::news_json(&document));
        }
        let filename = format!(
            "vulnerability-export-{}.json",
            chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
        );
        return Some(view::attachment(
            "application/json; charset=utf-8",
            &filename,
            serde_json::to_string_pretty(&documents).unwrap_or_default(),
        ));
    }
    if let Some(name) = ctx.path.strip_prefix("/api/reviews/") {
        if ctx.method == Method::GET {
            if canonical_name(state, name).is_none() {
                return Some(view::error(
                    StatusCode::NOT_FOUND,
                    "Review collection not found.",
                ));
            }
            let filter = match filter(ctx) {
                Ok(v) => v,
                Err(e) => return Some(view::error(StatusCode::BAD_REQUEST, &e)),
            };
            let page = ctx.arg("page").parse::<u64>().unwrap_or(1).max(1);
            let size = ctx
                .arg("page_size")
                .parse::<u64>()
                .unwrap_or(25)
                .clamp(1, 100);
            return Some(
                match query_rows(state, name, filter, (page - 1) * size, size as i64).await {
                    Ok((total, documents)) => view::json_response(
                        StatusCode::OK,
                        json!({"data":documents.iter().map(|d| {
                            let selection_id = db::id_string(d);
                            let provider = document_source(d);
                            json!({"collection":state.cfg.vulnerabilities_collection,"source":provider,"preview_url":preview_url(&provider, &selection_id),"selection_id":selection_id,"document":normalized_document(d)})
                        }).collect::<Vec<_>>(),"page":page,"page_size":size,"total":total,"pages":((total+size-1)/size).max(1)}),
                    ),
                    Err(_) => view::error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Unable to query the vulnerabilities database.",
                    ),
                },
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter_context(query: Vec<(&str, &str)>) -> ReqCtx {
        ReqCtx {
            method: Method::GET,
            path: "/api/reviews/search".into(),
            query: query
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
            headers: axum::http::HeaderMap::new(),
            body: Vec::new(),
            json: Value::Null,
            form: HashMap::new(),
            user: None,
        }
    }

    #[test]
    fn review_filter_accepts_frontend_time_windows() {
        for window in ["all", "daily", "week"] {
            assert!(filter(&filter_context(vec![("time_window", window)])).is_ok());
        }
        let custom = filter(&filter_context(vec![
            ("time_window", "custom"),
            ("start", "2026-06-01T08:30"),
            ("end", "2026-06-02T09:45"),
        ]))
        .expect("valid custom scrape time");
        assert!(format!("{custom:?}").contains("observed_at"));
        assert!(filter(&filter_context(vec![("time_window", "invalid")])).is_err());
    }

    #[test]
    fn review_filter_excludes_unknown_severity_unless_requested() {
        let known = filter(&filter_context(vec![("time_window", "all")])).unwrap();
        let known_text = format!("{known:?}");
        assert!(known_text.contains("Critical"));
        assert!(!known_text.contains("$exists"));

        let unknown = filter(&filter_context(vec![
            ("time_window", "all"),
            ("include_unknown", "true"),
            ("status", "High"),
        ]))
        .unwrap();
        assert!(format!("{unknown:?}").contains("$exists"));
    }

    #[test]
    fn review_filter_supports_literal_keywords_and_ignores_whitespace() {
        let blank = filter(&filter_context(vec![("search", "  \t ")])).unwrap();
        assert_eq!(blank, filter(&filter_context(Vec::new())).unwrap());
        let query = filter(&filter_context(vec![("search", "OpenSSL Widget+")])).unwrap();
        let serialized = serde_json::to_string(&query).unwrap();
        assert!(serialized.contains("OpenSSL"));
        assert!(serialized.contains("Widget\\\\+"));
        assert!(serialized.contains("details.affected.product"));
    }

    #[test]
    fn review_search_accepts_optional_inventory_and_validates_enabled_inventory() {
        let missing = filter_context(Vec::new());
        assert!(optional_vendor_product_filter(&missing).unwrap().is_none());

        let mut valid = filter_context(Vec::new());
        valid.method = Method::POST;
        valid.json = json!({
            "vendor_product_filter": {
                "enabled": true,
                "schema_version": 1,
                "include_possible_matches": false,
                "rows": [{"vendor": "Acme", "product": "Widget", "vendor_aliases": [], "product_aliases": []}]
            }
        });
        assert!(optional_vendor_product_filter(&valid).unwrap().is_some());
        valid.json["vendor_product_filter"]["enabled"] = json!(false);
        valid.json["vendor_product_filter"]["rows"] = json!([]);
        assert!(optional_vendor_product_filter(&valid).unwrap().is_none());
        valid.json["vendor_product_filter"]["enabled"] = json!(true);
        assert!(optional_vendor_product_filter(&valid).is_err());
        valid.json["vendor_product_filter"] = Value::Null;
        assert!(optional_vendor_product_filter(&valid).unwrap().is_none());
    }

    #[test]
    fn normalized_cve_document_restores_display_fields() {
        let document = doc! {
            "_id": "cve:2026-1234",
            "code": "2026-1234",
            "details": {
                "descriptions": vec![doc! {"value": "A useful description."}],
                "affected": vec![doc! {"vendor": "Acme", "product": "Widget"}],
            },
        };

        let normalized = normalized_document(&document);
        assert_eq!(normalized["description"], "A useful description.");
        assert_eq!(normalized["vendor"], "Acme");
        assert_eq!(normalized["product"], "Widget");
        assert_eq!(normalized["affected"], json!(["Acme Widget"]));
        assert_eq!(normalized["cve"], "CVE-2026-1234");
        assert!(normalized.get("_id").is_none());
    }

    #[test]
    fn normalized_cve_document_keeps_existing_view_fields() {
        let document = doc! {
            "code": "2026-1234",
            "description": "View description",
            "affected": ["View vendor View product"],
            "vendor": "View vendor",
            "product": "View product",
            "details": {
                "descriptions": vec![doc! {"value": "Raw description"}],
                "affected": vec![doc! {"vendor": "Raw vendor", "product": "Raw product"}],
            },
        };

        let normalized = normalized_document(&document);
        assert_eq!(normalized["description"], "View description");
        assert_eq!(normalized["affected"], json!(["View vendor View product"]));
        assert_eq!(normalized["vendor"], "View vendor");
        assert_eq!(normalized["product"], "View product");
    }

    #[test]
    fn unified_provider_document_uses_provider_normalization() {
        let document = doc! {
            "_id": "govcert:alert-1",
            "source": {"provider":"govcert"},
            "details": {
                "description": "A provider-specific description.",
                "affected_systems": ["Example Gateway"],
                "impact": ["High"],
            },
        };
        let normalized = normalized_document(&document);
        assert_eq!(document_source(&document), "govcert");
        assert_eq!(
            normalized["description"],
            "A provider-specific description."
        );
        assert_eq!(normalized["affected"], json!(["Example Gateway"]));
        assert_eq!(normalized["severity"], "High");
    }

    #[test]
    fn wiz_uuid_is_never_a_cve_and_editorial_status_is_not_severity() {
        let mut document = doc! {
            "_id":"wiz:11111111-2222-4333-8444-555555555555",
            "code":"11111111-2222-4333-8444-555555555555",
            "source":{"provider":"wiz"},
            "details":{
                "content":"Available incident text.",
                "impact":["High business impact"],
                "targeted_technologies":["Example Cloud"],
                "source_status":"Finalized",
            },
        };
        assert_eq!(cve_id(&document), "");
        let value = normalized_document(&document);
        assert!(value.get("cve").is_none());
        assert!(value.get("severity").is_none());
        assert!(value.get("classification").is_none());
        assert_eq!(value["description"], "Available incident text.");
        assert_eq!(value["affected"], json!(["Example Cloud"]));
        document.insert("cve_ids", vec!["CVE-2026-12345", "CVE-2026-54321"]);
        assert_eq!(cve_id(&document), "CVE-2026-12345");
        assert_eq!(normalized_document(&document)["cve"], "CVE-2026-12345");
    }

    #[test]
    fn only_known_legacy_review_names_are_accepted() {
        assert!(known_source("cve"));
        assert!(known_source("zimbra"));
        assert!(!known_source("fake"));
    }

    #[test]
    fn rendered_preview_url_encodes_source_and_identifier() {
        assert_eq!(
            preview_url("f5 advisory", "cve/2026-1234"),
            "/generated-newsletters/f5%20advisory/cve%2F2026-1234/preview"
        );
    }
}
