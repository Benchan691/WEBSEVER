use crate::{AppState, ReqCtx, db, render, reviews, view};
use axum::{
    body::Bytes,
    http::{Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use futures::stream;
use mongodb::bson::{self, Document, doc, oid::ObjectId};
use regex::Regex;
use serde_json::{Value, json};
use std::{collections::HashSet, future::Future, sync::LazyLock, time::Duration};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

mod enriched;
mod worker;

pub(crate) use worker::start_worker;

pub(crate) const REPORT_RECORD_LIMIT: usize = 500;

fn report_document(job: &Document) -> Option<&Document> {
    job.get_document("report")
        .ok()
        .filter(|report| !report.is_empty())
}

fn job_public(document: &Document) -> Value {
    let mut job = db::public_id(db::bson_json(document));
    if let Some(obj) = job.as_object_mut() {
        obj.insert(
            "report_available".into(),
            json!(report_document(document).is_some()),
        );
        for name in [
            "records",
            "managed_by_user_id",
            "report",
            "html",
            "html_path",
            "html_updated_at",
            "pipeline_logs",
            "company_ai_conversation_id",
            "durable_queue",
            "worker_ready",
            "worker_claim",
            "worker_lease_until",
        ] {
            obj.remove(name);
        }
        if let Some(translations) = obj.get_mut("translations").and_then(Value::as_object_mut) {
            for (_, translation) in translations {
                if let Some(t) = translation.as_object_mut() {
                    t.remove("report");
                }
            }
        }
    }
    job
}
fn job_filter(state: &AppState, ctx: &ReqCtx, id: ObjectId) -> Document {
    if ctx.is_top_admin(state) {
        doc! {"_id":id}
    } else {
        doc! {"_id":id,"managed_by_user_id":ctx.user_id()}
    }
}
async fn job(state: &AppState, ctx: &ReqCtx, id: &str) -> Option<Document> {
    let id = db::object_id(id)?;
    db::find_one(&state.web, "report_jobs", job_filter(state, ctx, id))
        .await
        .ok()
        .flatten()
}
async fn fields(ctx: &ReqCtx) -> Result<(Value, Option<Vec<u8>>), String> {
    let content_type = ctx
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.starts_with("multipart/form-data") {
        return Ok((ctx.json.clone(), None));
    }
    let boundary = multer::parse_boundary(content_type).map_err(|e| e.to_string())?;
    let bytes = Bytes::from(ctx.body.clone());
    let body = stream::once(async move { Ok::<Bytes, std::io::Error>(bytes) });
    let mut multipart = multer::Multipart::new(body, boundary);
    let mut map = serde_json::Map::new();
    let mut upload = None;
    while let Some(field) = multipart.next_field().await.map_err(|e| e.to_string())? {
        let name = field.name().unwrap_or("").to_owned();
        let bytes = field.bytes().await.map_err(|e| e.to_string())?;
        if name == "json_file" {
            if bytes.len() > 20 * 1024 * 1024 {
                return Err("Uploaded JSON is limited to 20 MB.".into());
            }
            upload = Some(bytes.to_vec());
        } else {
            map.insert(
                name,
                Value::String(String::from_utf8_lossy(&bytes).to_string()),
            );
        }
    }
    Ok((Value::Object(map), upload))
}
fn first_text(value: &Value, fields: &[&str]) -> String {
    for key in fields {
        if let Some(v) = value.get(*key) {
            if let Some(s) = v.as_str() {
                if !s.trim().is_empty() {
                    return s.trim().to_owned();
                }
            }
            if let Some(a) = v.as_array() {
                if let Some(s) = a.iter().find_map(Value::as_str) {
                    if !s.trim().is_empty() {
                        return s.trim().to_owned();
                    }
                }
            }
        }
    }
    String::new()
}

pub(crate) fn record_title(record: &Value) -> String {
    let title = first_text(record, &["title", "vulName", "advisory_title"]);
    if title.is_empty() {
        first_text(
            &record["details"],
            &["title", "vulName", "advisory_title", "code", "cve"],
        )
    } else {
        title
    }
}

fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => {
            if s.trim().is_empty() {
                vec![]
            } else {
                vec![s.trim().to_owned()]
            }
        }
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(map) => map.values().flat_map(strings).collect(),
        _ => vec![],
    }
}

pub(crate) fn record_cve_ids(record: &Value) -> Vec<String> {
    static CVE_MENTION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b").unwrap());
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let primary = match record["source"]["provider"].as_str() {
        Some("cve") => Some(reviews::cve_id_from_value(record)),
        Some("nvd") => crate::newsletter_normalizer::nvd_cve_id(record, &record["details"], &[]),
        _ => None,
    };
    if let Some(primary) = primary.filter(|id| !id.is_empty()) {
        seen.insert(primary.clone());
        ids.push(primary);
    }
    for text in strings(record) {
        for matched in CVE_MENTION.find_iter(&text) {
            let id = matched.as_str().to_ascii_uppercase();
            if seen.insert(id.clone()) {
                ids.push(id);
            }
        }
    }
    ids
}

fn template_report(records: &[Value]) -> Value {
    let mut highlights = Vec::new();
    let mut recommendations = Vec::new();
    let mut with_severity = 0;
    let mut with_affected = 0;
    let mut with_recommendation = 0;
    let mut with_reference = 0;
    let mut has_news = false;
    for (index, record) in records.iter().enumerate() {
        let details = &record["details"];
        let source = record["source"]["provider"].as_str().unwrap_or_default();
        let title = record_title(record);
        let title = if title.is_empty() {
            format!("Vulnerability record {}", index + 1)
        } else {
            title
        };
        let code = first_text(record, &["code", "cve", "cve_ids"]);
        let severity = first_text(record, &["severity", "risk", "priority"]);
        let severity = if severity.is_empty() {
            first_text(details, &["severity", "risk", "priority", "hazardLevel"])
        } else {
            severity
        };
        let mut summary = first_text(details, &["summary", "description", "overview", "impacts"]);
        let mut affected = [
            "affected",
            "affected_products",
            "systems_affected",
            "products",
        ]
        .iter()
        .flat_map(|key| strings(&details[*key]))
        .collect::<Vec<_>>();
        let mut refs = ["references", "reference_links", "related_links", "urls"]
            .iter()
            .flat_map(|key| strings(&details[*key]))
            .collect::<Vec<_>>();
        let recs = [
            "recommendation",
            "recommendations",
            "solution",
            "solutions",
            "remediation",
            "mitigation",
            "mitigations",
            "patch",
        ]
        .iter()
        .flat_map(|key| strings(&details[*key]))
        .collect::<Vec<_>>();
        let mut newsletter = json!({"overview":summary,"severity":if severity.is_empty(){vec![]}else{vec![severity.clone()]},"impacts":[],"affected":affected,"cves":if code.is_empty(){vec![]}else{vec![code.clone()]},"recommendations":recs,"references":refs,"related_links":[],"show_severity":!severity.is_empty(),"show_impacts":false,"show_affected":!affected.is_empty(),"show_recommendations":true,"labels":{"overview":"Overview:","severity":"Severity:","affected":"Affected system:","recommendations":"Recommendations:","references":"References:"}});
        if source == "splunk" {
            let normalized = crate::newsletter_normalizer::normalize(record, "splunk", &json!({}));
            for field in ["overview", "overview_blocks", "affected_table"] {
                newsletter[field] = normalized[field].clone();
            }
            newsletter["show_affected"] =
                json!(!affected.is_empty() || newsletter["affected_table"].is_object());
        }
        let mut source_link = first_text(&record["source"], &["detail_url", "url"]);
        if crate::source_categories::is_news(source) {
            has_news = true;
            newsletter = crate::newsletter_normalizer::normalize(record, source, &json!({}));
            if let Some(excerpt) = newsletter["article_excerpt"].as_str() {
                summary = excerpt.to_owned();
                newsletter["overview"] = json!(summary);
                newsletter["overview_blocks"] = if summary.is_empty() {
                    json!([])
                } else {
                    json!([{"kind":"paragraph", "text":summary}])
                };
            } else {
                summary = first_text(&newsletter, &["overview"]);
            }
            affected = strings(&newsletter["affected"]);
            refs = strings(&newsletter["references"]);
            source_link = refs.first().cloned().unwrap_or_default();
        }
        if !severity.is_empty() {
            with_severity += 1
        }
        if newsletter["show_affected"] == true {
            with_affected += 1
        }
        if !recs.is_empty() {
            with_recommendation += 1
        }
        if !refs.is_empty() {
            with_reference += 1
        };
        recommendations.extend(recs.clone());
        highlights.push(json!({"title":title,"code":code,"severity":severity,"summary":summary,"affected":affected,"references":refs,"source_link":source_link,"newsletter":newsletter}));
    }
    let n = records.len();
    let kind = if has_news { "source" } else { "vulnerability" };
    let summary = format!(
        "This report contains {n} {kind} {}. Severity or status data is available for {with_severity} of {n} records. Affected product or system data is available for {with_affected} of {n} records. Remediation guidance is available for {with_recommendation} of {n} records.",
        if n == 1 { "record" } else { "records" }
    );
    recommendations.sort();
    recommendations.dedup();
    if recommendations.is_empty() {
        recommendations.push("No recommendations were provided in the source records.".into())
    }
    json!({"title":"Cybersecurity Report","executive_summary":summary,"highlights":highlights,"trends":[format!("Severity or status coverage: {with_severity} of {n} records."),format!("Affected product or system coverage: {with_affected} of {n} records."),format!("Remediation guidance coverage: {with_recommendation} of {n} records."),format!("Reference coverage: {with_reference} of {n} records.")],"recommendations":recommendations,"template_mode":true})
}
fn log_event(now: bson::DateTime, message: &str) -> Document {
    doc! {"timestamp":now,"message":message}
}

fn prepare_job(
    mut job: Document,
    mut inputs: Vec<Document>,
    message: &str,
) -> (ObjectId, Document, Vec<Document>, bool) {
    let id = ObjectId::new();
    let now = bson::DateTime::now();
    let mode = db::string(&job, "generation_mode");
    let template = mode == "template";
    let count = inputs.len() as i64;
    job.extend(doc! {
        "_id": id, "effective_generation_mode": mode,
        "report_language": "en", "effective_report_language": "en",
        "source_count": count, "processed_count": 0, "current_position": 0,
        "item_fallback_count": 0, "created_at": now, "updated_at": now,
        "provider": if template { "Fixed Template" } else { "MongoDB + llama-server" },
        "model": if template { "Fixed Template" } else { "Enriched Weekly" },
        "progress_percent": 0, "progress_current": 0, "progress_total": count,
        "progress_label": "Queued", "pipeline_logs": [log_event(now, message)]
    });
    let durable = worker::prepare_job(&mut job);
    for (position, input) in inputs.iter_mut().enumerate() {
        input.insert("job_id", id);
        input.insert("position", position as i64);
    }
    (id, job, inputs, durable)
}

pub(crate) async fn queue_scheduled_job(
    state: &AppState,
    claimed: Document,
    mut schedule: Document,
    job: Document,
    inputs: Vec<Document>,
) -> Result<(), mongodb::error::Error> {
    let count = inputs.len() as i64;
    schedule.insert("report_profile.last_match_count", count);
    let queued = (count > 0).then(|| prepare_job(job, inputs, "Scheduled report queued."));
    if let Some((id, ..)) = &queued {
        schedule.insert("report_profile.last_job_id", id.to_hex());
    }
    let mut session = state.web.client().start_session().await?;
    session
        .start_transaction()
        .write_concern(worker::write_concern())
        .await?;
    let claim = db::collection(&state.web, "sub_account")
        .update_one(claimed, doc! {"$set": schedule})
        .session(&mut session)
        .await?;
    if claim.modified_count == 0 {
        return session.abort_transaction().await;
    }
    if let Some((_, job, inputs, _)) = queued {
        db::collection(&state.web, "report_job_inputs")
            .insert_many(inputs)
            .session(&mut session)
            .await?;
        db::collection(&state.web, "report_jobs")
            .insert_one(job)
            .session(&mut session)
            .await?;
    }
    session.commit_transaction().await
}

pub(crate) async fn create_job(
    state: &AppState,
    job: Document,
    inputs: Vec<Document>,
    message: &str,
) -> Result<ObjectId, mongodb::error::Error> {
    let (id, job, inputs, durable) = prepare_job(job, inputs, message);
    let records = db::collection(&state.web, "report_job_inputs");
    let jobs = db::collection(&state.web, "report_jobs");
    let result = async {
        let save_inputs = records.insert_many(inputs);
        let publish_job = jobs.insert_one(job);
        if durable {
            save_inputs.write_concern(worker::write_concern()).await?;
            publish_job.write_concern(worker::write_concern()).await
        } else {
            save_inputs.await?;
            publish_job.await
        }
    }
    .await;
    let Err(error) = result else { return Ok(id) };
    match jobs.find_one(doc! {"_id": id}).await {
        Ok(Some(_)) => return Ok(id),
        Ok(None) => {
            if let Err(cleanup) = records.delete_many(doc! {"job_id": id}).await {
                tracing::warn!(%id, %cleanup, "Unable to clean up incomplete report inputs");
            }
        }
        Err(check) => {
            tracing::warn!(%id, %check, "Unable to check whether the report job was created")
        }
    };
    Err(error)
}

fn saved_progress_events(document: &Document) -> Vec<bson::Bson> {
    let event = |field, message| {
        let mut entry = doc! {"message":message};
        if let Some(timestamp) = document.get(field) {
            entry.insert("timestamp", timestamp.clone());
        }
        bson::Bson::Document(entry)
    };
    let mut logs = Vec::new();
    if document.contains_key("created_at") {
        logs.push(event("created_at", "Report created.".to_owned()));
    }
    if document.contains_key("started_at") {
        logs.push(event("started_at", "Report generation started.".to_owned()));
    }
    let detail = [
        db::string(document, "error"),
        db::string(document, "status_message"),
    ]
    .into_iter()
    .find(|message| !message.is_empty());
    let stage = db::string(document, "progress_label");
    let last = detail.unwrap_or_else(|| match document.get_str("status") {
        Ok("completed") => "Report completed.".into(),
        Ok("failed") => "Report generation failed.".into(),
        Ok("cancelled") => "Report cancelled.".into(),
        Ok("queued") => "Waiting for the report worker.".into(),
        _ if !stage.is_empty() => format!("Last saved stage · {stage}"),
        _ => String::new(),
    });
    if !last.is_empty() {
        logs.push(event("updated_at", last));
    }
    logs
}

fn log_response(document: &Document) -> Value {
    let mut result = Document::new();
    for key in [
        "status",
        "progress_label",
        "progress_current",
        "progress_total",
        "progress_percent",
        "status_message",
        "error",
        "created_at",
        "started_at",
        "updated_at",
    ] {
        if let Some(value) = document.get(key) {
            result.insert(key, value.clone());
        }
    }
    result.insert(
        "logs",
        document
            .get_array("pipeline_logs")
            .ok()
            .filter(|logs| !logs.is_empty())
            .cloned()
            .unwrap_or_else(|| saved_progress_events(document)),
    );
    db::bson_json(&result)
}

struct Pipeline<'a> {
    state: &'a AppState,
    id: ObjectId,
    total: usize,
    claim: Option<worker::Claim>,
}

impl Pipeline<'_> {
    async fn write(
        &self,
        mut filter: Document,
        mut values: Document,
        message: Option<&str>,
    ) -> Result<bool, String> {
        let now = bson::DateTime::now();
        filter.insert("_id", self.id);
        let filter = match self.claim {
            Some(claim) => doc! {"$and":[filter, claim.filter()]},
            None => filter,
        };
        values.insert("updated_at", now);
        let terminal = matches!(values.get_str("status"), Ok("completed" | "failed"));
        let mut changes = doc! {"$set":values};
        if let Some(message) = message {
            changes.insert("$push", doc! {"pipeline_logs":log_event(now, message)});
        }
        if terminal && self.claim.is_some() {
            changes.insert("$unset", doc! {"worker_claim":"", "worker_lease_until":""});
        }
        let jobs = db::collection(&self.state.web, "report_jobs");
        let update = jobs.update_one(filter, changes);
        let result = if self.claim.is_some() {
            update.write_concern(worker::write_concern()).await
        } else {
            update.await
        };
        result
            .map(|result| result.matched_count == 1)
            .map_err(|error| format!("Unable to save report job progress: {error}"))
    }

    async fn step(
        &self,
        stage: &str,
        position: usize,
        percent: usize,
        message: &str,
    ) -> Result<(), String> {
        if self
            .write(
                doc! {"status":"running"},
                doc! {"progress_label":stage,"progress_current":position as i64,
                "progress_total":self.total as i64,"progress_percent":percent as i64,
                "status_message":message},
                Some(message),
            )
            .await?
        {
            Ok(())
        } else {
            Err("Report job stopped.".into())
        }
    }

    async fn with_progress<T>(
        &self,
        activity: &str,
        work: impl Future<Output = T>,
    ) -> Result<T, String> {
        let start = Instant::now();
        let interval = Duration::from_secs(15);
        let mut ticks = interval_at(start + interval, interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                result = &mut work => return Ok(result),
                _ = ticks.tick() => {
                    let message = format!("{activity} · Waiting {} seconds for a response", start.elapsed().as_secs());
                    if !self.write(
                        doc! {"status":"running"},
                        doc! {"status_message":&message},
                        Some(&message),
                    ).await? {
                        return Err("Report job stopped.".into());
                    }
                }
            }
        }
    }

    async fn generate(&self, job: &Document) -> Result<bool, String> {
        let inputs = db::find_sorted(
            &self.state.web,
            "report_job_inputs",
            doc! {"job_id":self.id},
            doc! {"position":1},
            REPORT_RECORD_LIMIT as i64,
        )
        .await
        .map_err(|error| format!("Unable to load report sources: {error}"))?;
        let mut records = Vec::with_capacity(inputs.len());
        for (index, item) in inputs.into_iter().enumerate() {
            let position = index + 1;
            self.step(
                "Loading sources",
                position,
                10 * index / self.total.max(1),
                &format!("Loading source {position} of {}.", self.total),
            )
            .await?;
            let record = if let Ok(details) = item.get_document("details") {
                let mut value = db::news_json(&item);
                value["details"] = db::bson_json(details);
                value
            } else if let Ok(uploaded) = item.get_document("uploaded_record") {
                db::news_json(uploaded)
            } else if let Some(record_id) = item.get("record_id") {
                let document = db::find_one(
                    &self.state.vuln,
                    &self.state.cfg.vulnerabilities_collection,
                    doc! {"_id": {"$eq": record_id.clone()}},
                )
                .await
                .map_err(|error| format!("Unable to load report record {position}: {error}"))?
                .ok_or_else(|| format!("Report record {position} is no longer available."))?;
                let mut value = db::news_json(&document);
                if !value["details"].is_object() {
                    value["details"] = json!({});
                }
                value
            } else {
                let source = db::string(&item, "source_collection");
                let selection_id = db::string(&item, "selection_id");
                let document = reviews::resolve(self.state, &source, &selection_id)
                    .await
                    .ok_or_else(|| format!("Selected record not found: {selection_id}"))?;
                db::news_json(&document)
            };
            if !record["details"].is_object() {
                return Err(format!("Selected record {position} has no details object."));
            }
            records.push(record);
        }
        if records.len() != self.total || records.is_empty() {
            return Err(format!(
                "Expected {} report records and loaded {}.",
                self.total,
                records.len()
            ));
        }
        if !self
            .write(
                doc! {"status":"running"},
                doc! {"processed_count":self.total as i64,"current_position":self.total as i64},
                None,
            )
            .await?
        {
            return Ok(false);
        }
        let report = if job.get_str("generation_mode") == Ok("template") {
            self.step(
                "Generating report",
                self.total,
                80,
                "Formatting the report sources.",
            )
            .await?;
            template_report(&records)
        } else {
            enriched::generate(self, &records, &db::string(job, "search_prompt")).await?
        };
        self.step("Saving report", self.total, 98, "Saving the report.")
            .await?;
        self.complete(&report, "Report completed.").await
    }

    async fn complete(&self, report: &Value, message: &str) -> Result<bool, String> {
        let report = db::json_doc(report)
            .map_err(|error| format!("Unable to encode the report: {error}"))?;
        self.write(
            doc! {"status":"running"},
            doc! {"status":"completed","report":report,"progress_percent":100,
            "progress_current":self.total as i64,"progress_label":"Completed",
            "status_message":message,"completed_at":bson::DateTime::now()},
            Some(message),
        )
        .await
    }

    async fn fail(&self, error: &str) {
        if let Err(save_error) = self
            .write(
                doc! {"status":{"$in":["queued","running"]}},
                doc! {"status":"failed","error":error,"status_message":error},
                Some(&format!("Report failed. {error}")),
            )
            .await
        {
            tracing::error!(id = %self.id, %error, %save_error, "Unable to mark report job failed");
        }
    }
}

pub(crate) fn durable_jobs_enabled() -> bool {
    worker::enabled()
}

pub(crate) async fn run(state: AppState, id: ObjectId) -> bool {
    let jobs = db::collection(&state.web, "report_jobs");
    loop {
        let job = match jobs.find_one(doc! {"_id":id}).await {
            Ok(Some(job)) => job,
            Ok(None) => return false,
            Err(error) => {
                tracing::error!(%id, %error, "Unable to load report job");
                return false;
            }
        };
        if job.get_bool("durable_queue") != Ok(true) {
            return execute(&state, job, None).await;
        }
        match job.get_str("status") {
            Ok("completed") => return true,
            Ok("queued" | "running") => tokio::time::sleep(Duration::from_secs(2)).await,
            _ => return false,
        }
    }
}

async fn execute(state: &AppState, job: Document, claim: Option<worker::Claim>) -> bool {
    let Ok(id) = job.get_object_id("_id") else {
        return false;
    };
    let count = job
        .get_i64("source_count")
        .or_else(|_| job.get_i32("source_count").map(i64::from))
        .unwrap_or(0);
    let pipeline = Pipeline {
        state,
        id,
        total: count.max(0) as usize,
        claim,
    };
    let translation = job.get_str("job_type") == Ok("translation");
    let (stage, message) = if translation {
        ("Translating report", "Preparing report translation.")
    } else {
        ("Loading sources", "Loading report sources.")
    };
    let (filter, values) = if claim.is_some() {
        (doc! {"status":"running"}, doc! {"progress_label":stage})
    } else {
        (
            doc! {"status":{"$in":["queued","running"]},"started_at":{"$exists":false}},
            doc! {"status":"running","started_at":bson::DateTime::now(),"progress_label":stage},
        )
    };
    let result = async {
        if !pipeline.write(filter, values, Some(message)).await? {
            return Ok(false);
        }
        if translation {
            let source_id = job
                .get_object_id("translated_from_job_id")
                .map_err(|_| "The original report is missing.".to_owned())?;
            let language = job.get_str("report_language").unwrap_or_default();
            translate(&pipeline, source_id, language).await
        } else {
            pipeline.generate(&job).await
        }
    }
    .await;
    match result {
        Ok(true) => {
            let _ = db::collection(&state.web, "report_job_inputs")
                .delete_many(doc! {"job_id":id})
                .await;
            true
        }
        Ok(false) => false,
        Err(error) => {
            pipeline.fail(&error).await;
            false
        }
    }
}

fn parse_json_content(content: &str) -> Result<Value, String> {
    if let Ok(v) = serde_json::from_str(content) {
        return Ok(v);
    }
    let start = content
        .find('{')
        .ok_or("AI response did not contain JSON.")?;
    let end = content
        .rfind('}')
        .ok_or("AI response did not contain JSON.")?;
    let candidate = content
        .get(start..=end)
        .ok_or("AI response contained invalid JSON.")?;
    serde_json::from_str(candidate).map_err(|_| "AI response contained invalid JSON.".into())
}
async fn llama_json(state: &AppState, prompt: &str, compact: bool) -> Result<Value, String> {
    llama_json_request(
        state,
        prompt,
        compact.then(|| json!({"type":"json_object"})),
        4096,
    )
    .await
}

pub(crate) async fn llama_json_with_schema(
    state: &AppState,
    prompt: &str,
    schema: &Value,
    max_tokens: u32,
) -> Result<Value, String> {
    llama_json_request(state, prompt, Some(llama_schema_format(schema)), max_tokens).await
}

fn llama_messages(prompt: &str) -> Value {
    json!([
        {"role":"system","content":"Return only valid JSON. Do not include markdown."},
        {"role":"user","content":prompt},
    ])
}

fn llama_schema_format(schema: &Value) -> Value {
    json!({"type":"json_object","schema":schema})
}

pub(crate) fn llama_schema_input(prompt: &str, schema: &Value) -> String {
    json!({"messages":llama_messages(prompt),"response_format":llama_schema_format(schema)})
        .to_string()
}

pub(crate) fn llama_base_url(state: &AppState) -> String {
    state
        .cfg
        .value(
            "ENRICHED_LLM_BASE_URL",
            "/enriched/llm_base_url",
            json!("http://localhost:9000/v1"),
        )
        .as_str()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_owned()
}

async fn llama_json_request(
    state: &AppState,
    prompt: &str,
    response_format: Option<Value>,
    max_tokens: u32,
) -> Result<Value, String> {
    let model = state
        .cfg
        .value("ENRICHED_LLM_MODEL", "/enriched/llm_model", json!(""));
    let url = format!("{}/chat/completions", llama_base_url(state));
    let mut payload = json!({"model":model,"messages":llama_messages(prompt),"temperature":0.1,"max_tokens":max_tokens});
    if let Some(format) = response_format {
        payload["chat_template_kwargs"] = json!({"enable_thinking":false});
        payload["response_format"] = format;
    }
    let response = state
        .http
        .post(url)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(300))
        .send()
        .await
        .map_err(|e| format!("llama-server request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("llama-server returned HTTP {}", response.status()));
    }
    let value: Value = response.json().await.map_err(|e| e.to_string())?;
    let content = value
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or("llama-server returned no message.")?;
    parse_json_content(content)
}
async fn translate(
    pipeline: &Pipeline<'_>,
    source_id: ObjectId,
    language: &str,
) -> Result<bool, String> {
    let source = db::collection(&pipeline.state.web, "report_jobs")
        .find_one(doc! {"_id":source_id})
        .await
        .map_err(|error| format!("Unable to load the original report: {error}"))?
        .ok_or("The original report no longer exists.")?;
    let report = report_document(&source)
        .map(db::bson_json)
        .ok_or("The original report has no saved content.")?;
    let target = if language == "zh" {
        "Traditional Chinese"
    } else {
        "Simplified Chinese"
    };
    let translated = if is_grouped_report(&report) {
        enriched::translate(pipeline, report, target).await?
    } else {
        let prompt = format!(
            "Translate all human-readable strings in this JSON report into {target}. Preserve keys, URLs, CVE identifiers, and structure exactly. Return valid JSON only. Report: {report}"
        );
        pipeline
            .with_progress(
                "Translating report",
                llama_json(pipeline.state, &prompt, false),
            )
            .await??
    };
    pipeline
        .complete(&translated, "Translation completed.")
        .await
}
pub(crate) fn is_grouped_report(report: &Value) -> bool {
    matches!(report["schema_version"].as_i64(), Some(2 | 3))
}

pub(crate) fn render_grouped_report(
    templates: &minijinja::Environment<'_>,
    report: &Value,
    language: &str,
) -> Result<String, minijinja::Error> {
    let html_language = match language {
        "zh" => "zh-Hant",
        "ch" => "zh-Hans",
        _ => "en",
    };
    templates
        .get_template("reports/grouped.html")?
        .render(json!({
            "report":report,
            "report_language":language,
            "html_language":html_language,
        }))
}

fn report_output_error(
    state: &AppState,
    ctx: &ReqCtx,
    attachment: bool,
    status: StatusCode,
    message: &str,
) -> Response {
    if attachment {
        return view::error(status, message);
    }
    let mut response = render(
        state,
        ctx,
        "reports/preview_status.html",
        json!({"message":message}),
    );
    *response.status_mut() = status;
    response
}

async fn report_html(
    state: &AppState,
    ctx: &ReqCtx,
    document: &Document,
    attachment: bool,
) -> Response {
    let stored_language = ["effective_report_language", "report_language"]
        .into_iter()
        .filter_map(|key| document.get_str(key).ok())
        .find(|language| matches!(*language, "en" | "zh" | "ch"))
        .unwrap_or("en");
    let language = ctx.arg("language");
    let language = if language.is_empty() {
        stored_language.to_owned()
    } else {
        language
    };
    if !matches!(language.as_str(), "en" | "zh" | "ch") {
        return report_output_error(
            state,
            ctx,
            attachment,
            StatusCode::BAD_REQUEST,
            "Invalid report language.",
        );
    }
    let mut report = report_document(document).map(db::bson_json);
    if language != "en"
        && language != stored_language
        && db::string(document, "input_source") != "translation"
    {
        let id = document.get_object_id("_id").unwrap();
        let translation = db::find_one(
            &state.web,
            "report_jobs",
            doc! {"translated_from_job_id":id,"report_language":&language,"status":"completed"},
        )
        .await
        .ok()
        .flatten();
        report = translation.and_then(|t| report_document(&t).map(db::bson_json));
    }
    let Some(report) = report else {
        let (status, message) = match document.get_str("status") {
            Ok("queued" | "running") => (
                StatusCode::CONFLICT,
                "Preview is available after the report finishes generating.",
            ),
            _ => (StatusCode::NOT_FOUND, "Report preview unavailable."),
        };
        return report_output_error(state, ctx, attachment, status, message);
    };
    let mut response = if is_grouped_report(&report) {
        match render_grouped_report(&state.templates, &report, &language) {
            Ok(html) => Html(html).into_response(),
            Err(error) => {
                tracing::error!(%error, "Unable to render grouped report");
                return report_output_error(
                    state,
                    ctx,
                    attachment,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Unable to render the saved report.",
                );
            }
        }
    } else {
        let mode = db::string(document, "generation_mode");
        let count = document.get_i64("source_count").unwrap_or(0);
        let generated = format!(
            "Generated {} from {} source records.",
            chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
            count
        );
        let labels = json!({"executive_summary":"Executive Summary","trends":"Trends","affected":"Affected","references":"References","recommended_actions":"Recommended Actions","strategic_recommendations":"Strategic Recommendations","high_priority_vulnerabilities":"High-Priority Vulnerabilities","vulnerability_cards":"Report Details","severity":"Severity","cves":"CVEs","vulnerability_overview":"Overview","risk_and_impact":"Risk and Impact","remediation_guidance":"Remediation Guidance","source_references":"Source References"});
        let template = if mode == "template" {
            "reports/generated.html"
        } else {
            "reports/enriched.html"
        };
        render(
            state,
            ctx,
            template,
            json!({"report":report,"generated_label":generated,"source_count":count,"report_language":language,"html_language":if language=="en"{"en"}else if language=="zh"{"zh-Hant"}else{"zh-Hans"},"labels":labels}),
        )
    };
    if attachment {
        let id = db::id_string(document);
        response.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"report-{id}.html\"")
                .parse()
                .unwrap(),
        );
    }
    response
}

pub async fn handle(state: &AppState, ctx: &ReqCtx) -> Option<Response> {
    if ctx.path == "/reports" && ctx.method == Method::GET {
        return Some(render(state, ctx, "reports/index.html", json!({})));
    }
    if ctx.path == "/api/reports" && ctx.method == Method::GET {
        let filter = ctx.owner_filter(state);
        return Some(
            match db::find_sorted(
                &state.web,
                "report_jobs",
                filter,
                doc! {"created_at":-1},
                100,
            )
            .await
            {
                Ok(rows) => view::json_response(
                    StatusCode::OK,
                    json!({"data":rows.iter().map(job_public).collect::<Vec<_>>()}),
                ),
                Err(_) => view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to load report history.",
                ),
            },
        );
    }
    if ctx.path == "/api/reports" && ctx.method == Method::POST {
        let (data, upload) = match fields(ctx).await {
            Ok(v) => v,
            Err(e) => return Some(view::error(StatusCode::BAD_REQUEST, &e)),
        };
        let mode = first_text(&data, &["generation_mode"]);
        let mode = if mode.is_empty() {
            if upload.is_some() {
                "template"
            } else {
                "enriched_weekly"
            }
        } else {
            mode.as_str()
        };
        let mode = if matches!(mode, "ai" | "company_ai") {
            "enriched_weekly"
        } else {
            mode
        };
        if !matches!(mode, "template" | "enriched_weekly") {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Generation mode must be template or enriched_weekly.",
            ));
        }
        let language = first_text(&data, &["report_language"]);
        if !language.is_empty() && !matches!(language.as_str(), "en" | "zh" | "ch") {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "Invalid report language.",
            ));
        }
        let (source, inputs) = if let Some(filters) = data.get("filters") {
            if upload.is_some()
                || data["selections"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
            {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Choose one report input.",
                ));
            }
            let inputs = match reviews::report_inputs(state, filters, REPORT_RECORD_LIMIT + 1).await
            {
                Ok(inputs) => inputs,
                Err(response) => return Some(response),
            };
            if inputs.is_empty() {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "No records match the report filters. Adjust the filters and try again.",
                ));
            }
            if inputs.len() > REPORT_RECORD_LIMIT {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "More than 500 records match the report filters. Narrow the filters and try again.",
                ));
            }
            ("review_filters", inputs)
        } else if let Some(raw) = upload {
            if mode != "template" {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "JSON uploads use the Fixed Template report mode.",
                ));
            }
            let value: Value = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(_) => {
                    return Some(view::error(
                        StatusCode::BAD_REQUEST,
                        "Uploaded JSON is invalid.",
                    ));
                }
            };
            let Some(items) = value.as_array() else {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Uploaded JSON must be an array of documents.",
                ));
            };
            if items.iter().any(|v| !v["details"].is_object()) {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Each uploaded document must contain a details object.",
                ));
            }
            let inputs = match items
                .iter()
                .map(|item| db::json_doc(item).map(|record| doc! {"uploaded_record": record}))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(inputs) => inputs,
                Err(error) => return Some(view::error(StatusCode::BAD_REQUEST, &error)),
            };
            ("upload", inputs)
        } else {
            let Some(selections) = data.get("selections").and_then(Value::as_array) else {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Select between 1 and 500 vulnerability records.",
                ));
            };
            if selections.is_empty() || selections.len() > REPORT_RECORD_LIMIT {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Select between 1 and 500 vulnerability records.",
                ));
            }
            let mut items = Vec::new();
            for s in selections {
                let collection = s["collection"].as_str().unwrap_or("");
                let id = s["selection_id"].as_str().unwrap_or("");
                if !reviews::valid_collection_name(state, collection) {
                    return Some(view::error(
                        StatusCode::BAD_REQUEST,
                        "Invalid Vulnerability Reviews selection.",
                    ));
                }
                let Some(document) = reviews::resolve(state, collection, id).await else {
                    return Some(view::error(
                        StatusCode::BAD_REQUEST,
                        "Selected vulnerability not found.",
                    ));
                };
                items.push(doc! {
                    "source_collection": reviews::document_source(&document),
                    "selection_id": id, "identifier": id,
                });
            }
            ("review_selections", items)
        };
        if inputs.is_empty() || inputs.len() > REPORT_RECORD_LIMIT {
            return Some(view::error(
                StatusCode::BAD_REQUEST,
                "At least one vulnerability record is required.",
            ));
        }
        let durable = worker::enabled();
        let status = if mode == "template" && !durable {
            "running"
        } else {
            "queued"
        };
        let mut document = doc! {
            "generation_mode": mode, "status": status, "input_source": source,
            "search_prompt": first_text(&data, &["search_prompt"]),
        };
        if let Some(owner) = ctx.user_id() {
            document.insert("managed_by_user_id", owner);
        }
        let id = match create_job(state, document, inputs, "Report queued.").await {
            Ok(id) => id,
            Err(error) => {
                tracing::error!(%error, "Unable to create report job");
                return Some(view::error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Unable to create report job.",
                ));
            }
        };
        if !durable {
            tokio::spawn(run(state.clone(), id));
        }
        return Some(view::json_response(
            StatusCode::ACCEPTED,
            json!({"id":id.to_hex(),"status":status}),
        ));
    }
    for (path, collection) in [
        ("/api/reports/evidence-cache/purge", "source_evidence_cache"),
        ("/api/reports/search-cache/purge", "search_enrichment_cache"),
    ] {
        if ctx.path == path && ctx.method == Method::POST {
            return Some(
                match db::collection(&state.web, collection)
                    .delete_many(doc! {})
                    .await
                {
                    Ok(v) => view::json_response(
                        StatusCode::OK,
                        json!({"deleted_count":v.deleted_count}),
                    ),
                    Err(_) => {
                        view::error(StatusCode::SERVICE_UNAVAILABLE, "Unable to purge cache.")
                    }
                },
            );
        }
    }
    if let Some(rest) = ctx.path.strip_prefix("/api/reports/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        let Some(document) = job(state, ctx, id).await else {
            return Some(view::error(StatusCode::NOT_FOUND, "Report job not found."));
        };
        let oid = document.get_object_id("_id").unwrap();
        if action.is_empty() && ctx.method == Method::GET {
            return Some(view::json_response(StatusCode::OK, job_public(&document)));
        }
        if action.is_empty() && ctx.method == Method::DELETE {
            if matches!(document.get_str("status"), Ok("queued" | "running")) {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Cancel the report job before deleting it.",
                ));
            }
            let _ = db::collection(&state.web, "report_job_inputs")
                .delete_many(doc! {"job_id":oid})
                .await;
            let _ = db::collection(&state.web, "report_job_results")
                .delete_many(doc! {"job_id":oid})
                .await;
            let _ = db::collection(&state.web, "report_jobs")
                .delete_one(doc! {"_id":oid})
                .await;
            return Some(view::json_response(
                StatusCode::OK,
                json!({"id":id,"deleted":true}),
            ));
        }
        if action == "cancel" && ctx.method == Method::POST {
            let changed = db::collection(&state.web, "report_jobs")
                .update_one(
                    doc! {"_id":oid,"status":{"$in":["queued","running"]}},
                    doc! {"$set":{"status":"cancelled","updated_at":bson::DateTime::now(),
                        "status_message":"Cancelled by request."},
                        "$push":{"pipeline_logs":log_event(bson::DateTime::now(),"Report cancelled by request.")}},
                )
                .await
                .ok()
                .is_some_and(|v| v.matched_count > 0);
            return Some(if changed {
                view::json_response(StatusCode::OK, json!({"id":id,"status":"cancelled"}))
            } else {
                view::error(StatusCode::BAD_REQUEST, "Report job cannot be cancelled.")
            });
        }
        if action == "logs" && ctx.method == Method::GET {
            return Some(view::json_response(StatusCode::OK, log_response(&document)));
        }
        if action == "translations" && ctx.method == Method::POST {
            let language = ctx.field("language");
            if !matches!(language.as_str(), "zh" | "ch") {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Translation language must be zh or ch.",
                ));
            }
            if document.get_str("status") != Ok("completed") {
                return Some(view::error(
                    StatusCode::BAD_REQUEST,
                    "Only completed reports can be translated.",
                ));
            }
            let now = bson::DateTime::now();
            let mut translation = doc! {"job_type":"translation","input_source":"translation","translated_from_job_id":oid,"generation_mode":db::string(&document,"generation_mode"),"report_language":&language,"source_count":document.get_i64("source_count").unwrap_or(0),"status":"queued","created_at":now,"updated_at":now,"provider":"llama-server","model":format!("Translation ({language})"),"progress_percent":0,"progress_label":"Queued","pipeline_logs":[log_event(now, "Report translation queued.")]};
            if let Ok(owner) = document.get_object_id("managed_by_user_id") {
                translation.insert("managed_by_user_id", owner);
            }
            let durable = worker::prepare_job(&mut translation);
            let jobs = db::collection(&state.web, "report_jobs");
            let insert = jobs.insert_one(translation);
            let inserted = if durable {
                insert.write_concern(worker::write_concern()).await
            } else {
                insert.await
            };
            let inserted = match inserted {
                Ok(v) => v,
                Err(_) => {
                    return Some(view::error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Unable to start report translation.",
                    ));
                }
            };
            let translation_id = inserted.inserted_id.as_object_id().unwrap();
            if !durable {
                tokio::spawn(run(state.clone(), translation_id));
            }
            return Some(view::json_response(
                StatusCode::ACCEPTED,
                json!({"id":translation_id.to_hex(),"source_id":id,"language":language,"status":"queued"}),
            ));
        }
    }
    if let Some(rest) = ctx.path.strip_prefix("/reports/") {
        let Some((id, action)) = rest.split_once('/') else {
            return None;
        };
        if matches!(action, "preview" | "download") && ctx.method == Method::GET {
            let Some(document) = job(state, ctx, id).await else {
                return Some(report_output_error(
                    state,
                    ctx,
                    action == "download",
                    StatusCode::NOT_FOUND,
                    "Completed report not found.",
                ));
            };
            return Some(report_html(state, ctx, &document, action == "download").await);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_running_reports_show_saved_progress_when_the_log_is_empty() {
        let time = bson::DateTime::from_millis(1_795_000_000_000);
        let mut job = doc! {
            "status":"running","progress_label":"Generating report","progress_percent":80,
            "progress_current":4,"progress_total":4,
            "created_at":time,"started_at":time,"updated_at":time,"pipeline_logs":[]
        };
        let state = log_response(&job);
        assert_eq!(state["progress_label"], "Generating report");
        assert_eq!(state["logs"][0]["message"], "Report created.");
        assert_eq!(state["logs"][1]["message"], "Report generation started.");
        assert_eq!(
            state["logs"][2]["message"],
            "Last saved stage · Generating report"
        );
        assert!(state["logs"][2]["timestamp"].is_object());
        job.insert("pipeline_logs", vec!["Legacy entry"]);
        assert_eq!(log_response(&job)["logs"], json!(["Legacy entry"]));
    }

    #[test]
    fn malformed_ai_json_is_rejected_without_panicking() {
        assert!(parse_json_content("} unfinished {").is_err());
        assert_eq!(
            parse_json_content("text {\"findings\":[]}").unwrap(),
            json!({"findings":[]})
        );
    }

    #[test]
    fn preview_availability_requires_saved_report_output() {
        let mut job = doc! {"status":"running","processed_count":3};
        assert_eq!(job_public(&job)["report_available"], false);
        job.insert("status", "completed");
        assert_eq!(job_public(&job)["report_available"], false);
        job.insert("report", doc! {"title":"Saved output"});
        let public = job_public(&job);
        assert_eq!(public["report_available"], true);
        assert!(public.get("report").is_none());
    }

    #[test]
    fn report_cves_include_explicit_ids_from_non_cve_sources() {
        let article = json!({
            "source":{"provider":"wiz"},
            "code":"2026-45678",
            "cve_ids":["CVE-2025-55182"],
            "details":{
                "content":"Advisory update\ncve-2025-55182 and CVE-2026-12345",
                "references":[{"url":"https://example.com/CVE-2026-54321"}]
            }
        });
        assert_eq!(
            record_cve_ids(&article),
            vec!["CVE-2025-55182", "CVE-2026-12345", "CVE-2026-54321"]
        );
        assert!(
            record_cve_ids(&json!({"source":{"provider":"wiz"},"code":"2026-45678"})).is_empty()
        );
        assert_eq!(
            record_cve_ids(&json!({"source":{"provider":"cve"},"code":"2025-55182"})),
            vec!["CVE-2025-55182"]
        );
    }

    #[test]
    fn enriched_preview_renders_news_titles_and_legacy_cve_cards() {
        let html = view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .get_template("reports/enriched.html")
            .unwrap()
            .render(json!({
                "html_language":"en",
                "labels":{"cves":"CVEs"},
                "report":{
                    "title":"Mixed report",
                    "executive_summary":{"key_findings":[]},
                    "vulnerability_detail_table":{"rows":[
                        {"title":"News & analysis","cve_id":"CVE-2025-55182","cve_ids":["CVE-2025-55182","CVE-2026-12345"],"card_anchor":"record-1","source_urls":["https://example.com/article"]},
                        {"cve_id":"CVE-2021-44228","vendor":"Example"}
                    ]}
                }
            }))
            .unwrap();
        assert!(html.contains("News &amp; analysis"));
        assert!(html.contains("example.com"));
        assert!(html.contains("CVEs: CVE-2025-55182, CVE-2026-12345"));
        assert!(html.contains(r##"href="#CVE-2021-44228""##));
    }

    #[test]
    fn template_reports_use_a_publisher_excerpt_and_only_list_real_cves() {
        let report = template_report(&[json!({
            "title":"Security news",
            "code":"security/example-news",
            "source":{"provider":"bleepingcomputer", "detail_url":"https://example.com/example-news/"},
            "details":{"summary":"Research & <details>"}
        })]);
        let newsletter = &report["highlights"][0]["newsletter"];
        assert_eq!(newsletter["cves"], json!([]));
        assert_eq!(newsletter["show_recommendations"], false);
        let html = view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .get_template("reports/generated.html")
            .unwrap()
            .render(json!({"html_language":"en", "labels":{}, "report":report}))
            .unwrap();
        assert!(html.contains("Research &amp; &lt;details&gt;"));
        assert!(!html.contains("Research & <details>"));
    }

    #[test]
    fn template_reports_preserve_wiz_incidents_and_real_cves() {
        let mut record: Value =
            serde_json::from_str(include_str!("../tests/fixtures/wiz.json")).unwrap();
        record["details"]["content"] = json!("<script>unsafe</script>\nFull incident text.");
        let report = template_report(&[record.clone()]);
        let highlight = &report["highlights"][0];
        assert_eq!(highlight["code"], record["code"]);
        assert_eq!(highlight["newsletter"]["cves"], record["cve_ids"]);
        assert_eq!(highlight["source_link"], record["details"]["article_url"]);
        assert_eq!(highlight["severity"], "");
        assert_eq!(highlight["affected"], json!(["Acme Cloud Widget"]));
        let html = view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .get_template("reports/generated.html")
            .unwrap()
            .render(json!({"html_language":"en", "labels":{}, "report":report}))
            .unwrap();
        assert!(html.contains("Full incident text.</p>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>unsafe"));
        assert!(html.contains("Editorial status"));
        assert!(!html.contains("Severity:"));
        assert!(html.contains("Targeted technologies:"));
        record.as_object_mut().unwrap().remove("cve_ids");
        assert_eq!(
            template_report(&[record])["highlights"][0]["newsletter"]["cves"],
            json!([])
        );
    }

    #[test]
    fn template_reports_render_splunk_overview_and_product_tables() {
        let report = template_report(&[json!({
            "title": "Splunk advisory", "source": {"provider": "splunk"},
            "details": {
                "description": "Security fixes.",
                "tables": [{"headers": ["cve", "summary"], "rows": [["CVE-2026-12345", "A security fix"]]}],
                "product_status": [{"product": "Splunk Enterprise", "base_version": "10.0", "affected_version": "Below 10.0.2", "fix_version": "10.0.2"}]
            }
        })]);
        assert!(
            report["executive_summary"]
                .as_str()
                .unwrap()
                .contains("system data is available for 1 of 1")
        );
        let html = view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .get_template("reports/generated.html")
            .unwrap()
            .render(json!({"html_language": "en", "labels": {}, "report": report}))
            .unwrap();
        assert!(html.contains("class=\"source-overview-table\""));
        assert!(html.contains("A security fix"));
        assert!(html.contains("Base Version"));
        assert!(html.contains("Below 10.0.2"));
    }
}
