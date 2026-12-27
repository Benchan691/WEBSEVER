use super::{
    ProfileMatchBatch, newsletter_filter, newsletter_matches, newsletter_publication_cutoff,
    profile_has_collection_scope, selected_provider_names,
};
use crate::{AppState, db, vendor_filter_api};
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use mongodb::bson::{self, doc};
use std::collections::HashMap;

pub(crate) async fn match_finished_scrapes(
    state: &AppState,
    profile: &serde_json::Value,
    after: DateTime<Utc>,
    updates_enabled_at: Option<bson::DateTime>,
    limit: usize,
) -> Result<ProfileMatchBatch, Box<dyn std::error::Error + Send + Sync>> {
    let filters = &profile["filters"];
    let mut batch = ProfileMatchBatch {
        items: Vec::new(),
        last_scanned_at: None,
    };
    if limit == 0 || !profile_has_collection_scope(state, filters).await {
        return Ok(batch);
    }

    let collection_name = &state.cfg.vulnerabilities_collection;
    let collection = db::collection(&state.vuln, collection_name);
    let runs = db::collection(&state.vuln, &format!("{collection_name}_scrape_runs"));
    let base_filter = newsletter_filter(filters, collection_name);
    let after = bson::DateTime::from_millis(after.timestamp_millis());
    let published_after = newsletter_publication_cutoff(profile, after);
    let mut legacy = collection
        .find(doc! { "$and": [base_filter.clone(), doc! {
            "observed_at": {"$gt": after},
        }] })
        .sort(doc! {"observed_at": 1, "_id": 1})
        .await?;

    let mut run_filter = doc! {
        "status": {"$in": ["completed", "failed"]}, "finished_at": {"$gt": after},
    };
    let providers = selected_provider_names(filters, collection_name);
    if !providers.is_empty() {
        run_filter.insert("provider", doc! {"$in": providers});
    }
    let mut finished = runs
        .find(run_filter)
        .sort(doc! {"finished_at": 1, "_id": 1})
        .await?;

    let mut next_legacy = legacy.try_next().await?;
    let mut next_run = finished.try_next().await?;
    let mut cutoff = None;
    let mut providers_by_run = HashMap::new();
    loop {
        let observed = next_legacy
            .as_ref()
            .and_then(|row| db::date_field(row, "observed_at"));
        let finished_at = next_run
            .as_ref()
            .and_then(|row| db::date_field(row, "finished_at"));
        let Some(ready_at) = observed.into_iter().chain(finished_at).min() else {
            break;
        };
        if cutoff.is_some_and(|boundary| ready_at > boundary) {
            break;
        }
        if observed == Some(ready_at) {
            let document = next_legacy
                .take()
                .expect("observation timestamp requires a document");
            let run_id = document
                .get_document("details")
                .ok()
                .and_then(|details| details.get_str("scrape_run_id").ok());
            let mut tracked = false;
            if let Some(run_id) = run_id {
                if !providers_by_run.contains_key(run_id) {
                    let provider = runs
                        .find_one(doc! {"_id": run_id})
                        .projection(doc! {"provider": 1})
                        .await?
                        .and_then(|run| run.get_str("provider").ok().map(str::to_owned));
                    providers_by_run.insert(run_id.to_owned(), provider);
                }
                tracked = providers_by_run[run_id]
                    .as_deref()
                    .is_some_and(|provider| provider == crate::reviews::document_source(&document));
            }
            next_legacy = legacy.try_next().await?;
            if tracked {
                continue;
            }
            for item in newsletter_matches(
                state,
                vec![document],
                filters,
                published_after,
                updates_enabled_at,
                None,
            )
            .await?
            .into_iter()
            .flatten()
            {
                batch.items.push(item);
            }
        } else {
            let run = next_run.take().expect("finished timestamp requires a run");
            if let (Ok(run_id), Ok(provider)) = (run.get_str("_id"), run.get_str("provider")) {
                providers_by_run.insert(run_id.to_owned(), Some(provider.to_owned()));
                let completed = run.get_str("status") == Ok("completed");
                let mut members = collection
                    .find(doc! { "$and": [base_filter.clone(), doc! {
                        "details.scrape_run_id": run_id, "source.provider": provider,
                    }] })
                    .sort(doc! {"observed_at": 1, "_id": 1})
                    .await?;
                // Keep all pages of a run in the same delivery batch.
                loop {
                    let mut documents = Vec::new();
                    while documents.len() < vendor_filter_api::BATCH_SIZE {
                        let Some(document) = members.try_next().await? else {
                            break;
                        };
                        documents.push(document);
                    }
                    if documents.is_empty() {
                        break;
                    }
                    batch.items.extend(
                        newsletter_matches(
                            state,
                            documents,
                            filters,
                            published_after,
                            updates_enabled_at,
                            completed.then_some(run_id),
                        )
                        .await?
                        .into_iter()
                        .flatten(),
                    );
                }
            }
            next_run = finished.try_next().await?;
        }
        batch.last_scanned_at = ready_at.try_to_rfc3339_string().ok();
        if batch.items.len() >= limit && cutoff.is_none() {
            cutoff = Some(ready_at);
        }
    }
    Ok(batch)
}
