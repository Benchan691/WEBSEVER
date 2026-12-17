use super::{lease, newsletter_delivery_due};
use crate::subscriptions::{NewsletterMatch, NewsletterProductMatch};
use crate::{AppState, auth, db, mail, newsletter_normalizer, newsletters, source_categories};
use futures::TryStreamExt;
use mongodb::bson::{self, Document, doc, oid::ObjectId};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::AsyncFnMut;
use std::sync::LazyLock;

mod summary;

const ATTEMPTS: &str = "newsletter_group_attempts";
const MINIMUM_CVES: usize = 4;

pub(super) fn uses_scrape_completion(state: &AppState, profile: &Value) -> bool {
    let inventory = &profile["filters"]["vendor_product_filter"];
    state.cfg.newsletter_grouping_available()
        && inventory["enabled"] == true
        && inventory["rows"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
}

static CVE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(CVE-)?([0-9]{4}-[0-9]{4,})$").unwrap());

fn canonical_cve(value: &str, allow_bare: bool) -> Option<String> {
    let parts = CVE_ID.captures(value.trim())?;
    (allow_bare || parts.get(1).is_some()).then(|| format!("CVE-{}", &parts[2]))
}

struct Candidate<'a> {
    item: &'a NewsletterMatch,
    change: crate::subscriptions::NewsletterChange,
    source_version: Option<bson::DateTime>,
    run_id: &'a str,
    product: &'a NewsletterProductMatch,
    cves: BTreeSet<String>,
}

impl<'a> Candidate<'a> {
    fn from_item(item: &'a NewsletterMatch) -> Option<Self> {
        let run_id = item.scrape_run_id.as_deref()?;
        let product = item.product_match.as_ref()?;
        let allow_bare_code = matches!(item.source.as_str(), "cve" | "nvd");
        let cves = item
            .document
            .get_array("cve_ids")
            .ok()
            .into_iter()
            .flatten()
            .filter_map(bson::Bson::as_str)
            .filter_map(|value| canonical_cve(value, true))
            .chain(
                item.document
                    .get_str("code")
                    .ok()
                    .and_then(|value| canonical_cve(value, allow_bare_code)),
            )
            .collect::<BTreeSet<_>>();
        if cves.is_empty() {
            return None;
        }
        Some(Self {
            item,
            change: item.change,
            source_version: item.source_version_at,
            run_id,
            product,
            cves,
        })
    }
}

fn enough_cves(candidates: &[Candidate<'_>], members: &[usize]) -> bool {
    members.len() > 1
        && members
            .iter()
            .flat_map(|index| candidates[*index].cves.iter())
            .collect::<BTreeSet<_>>()
            .len()
            >= MINIMUM_CVES
}

fn product_groups(candidates: &[Candidate<'_>]) -> Vec<Vec<usize>> {
    let mut groups = BTreeMap::<(&str, &str, usize), Vec<usize>>::new();
    for (index, candidate) in candidates.iter().enumerate() {
        groups
            .entry((
                &candidate.item.source,
                candidate.run_id,
                candidate.product.row_index,
            ))
            .or_default()
            .push(index);
    }
    groups
        .into_values()
        .filter(|members| enough_cves(candidates, members))
        .collect()
}

struct CombinedMail {
    title: String,
    subject: String,
    html: String,
}

async fn render_group(
    state: &AppState,
    members: &[&Candidate<'_>],
    config: &Value,
    settings: &Value,
) -> Result<CombinedMail, String> {
    let source = &members[0].item.source;
    let normalized: Vec<_> = members
        .iter()
        .map(|candidate| {
            newsletters::normalize(&db::news_json(&candidate.item.document), source, config)
        })
        .collect();
    let cves: BTreeSet<&str> = members
        .iter()
        .flat_map(|candidate| candidate.cves.iter().map(String::as_str))
        .collect();
    let summary = summary::generate(state, &normalized, cves.len()).await?;
    let product: String = members[0]
        .product
        .product
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|ch| !ch.is_control())
        .take(100)
        .collect();
    let product = if product.is_empty() {
        "Product"
    } else {
        &product
    };
    let title = format!("{product} security updates ({} CVEs)", cves.len());
    let mut newsletter = newsletters::normalize_with_email_settings(
        &json!({
            "title": title, "details": {
                "intro": summary.overview,
                "impact": summary.impacts,
                "systems_affected": summary.affected_systems,
            },
        }),
        "hkcert",
        config,
        settings,
    );
    newsletter["field_order"] = json!([
        "title",
        "collection",
        "overview",
        "impacts",
        "affected",
        "cves"
    ]);
    newsletter["cves"] = json!(cves);
    newsletter["collection"] = json!(source);
    newsletter["publisher"] = json!(source_categories::display_name(source));
    let subject = newsletter_normalizer::email_subject(&title, source, config, settings);
    let subject = if members.iter().all(|row| row.change.is_revision()) {
        format!("[Updated] {subject}")
    } else {
        subject
    };
    let html = newsletters::render_html(state, "hkcert", &newsletter)
        .map_err(|error| error.to_string())?;
    Ok(CombinedMail {
        title,
        subject,
        html,
    })
}

pub(super) struct DeliverySettings<'a> {
    pub subscription_id: ObjectId,
    pub owner: Option<ObjectId>,
    pub snapshot: &'a Document,
    pub template_config: &'a Value,
    pub email_settings: &'a Value,
    pub copies: &'a mail::CopyRecipients,
}

fn member_receipts(members: &[&Candidate<'_>]) -> Vec<Document> {
    members
        .iter()
        .map(|member| {
            let item = member.item;
            let mut receipt = doc! {
                "selection_id": &item.selection_id,
                "news_observed_at": item.observed_at,
                "is_update": member.change.is_revision(),
            };
            if let Some(version) = member.source_version {
                receipt.insert("source_version_at", version);
            }
            receipt
        })
        .collect()
}

fn attempt_id(identity: &Value) -> String {
    format!(
        "combined-{:x}",
        Sha256::digest(identity.to_string().as_bytes())
    )
}

async fn record_delivery(state: &AppState, attempt: &Document) -> Result<(), String> {
    let id = attempt.get_str("_id").map_err(|error| error.to_string())?;
    let mut receipt = attempt
        .get_document("receipt")
        .map_err(|error| error.to_string())?
        .clone();
    let sent_at = attempt
        .get_datetime("sent_at")
        .map_err(|error| error.to_string())?;
    receipt.insert("sent_at", *sent_at);
    db::collection(&state.web, "newsletter_deliveries")
        .update_one(doc! {"_id": id}, doc! {"$setOnInsert": receipt})
        .upsert(true)
        .write_concern(lease::concern())
        .await
        .map_err(|error| format!("Unable to save combined newsletter delivery: {error}"))?;
    db::collection(&state.web, ATTEMPTS)
        .delete_one(doc! {"_id": id, "state": "accepted"})
        .write_concern(lease::concern())
        .await
        .map_err(|error| format!("Unable to close accepted newsletter delivery: {error}"))?;
    Ok(())
}

pub(super) async fn recover(state: &AppState, subscription_id: ObjectId) -> Result<bool, String> {
    let attempts = db::collection(&state.web, ATTEMPTS);
    let mut pending = attempts.find(doc! {
        "receipt.subscription_id": subscription_id, "state": {"$in": ["accepted", "attempting"]},
    }).await.map_err(|error| format!("Unable to read combined newsletter attempts: {error}"))?;
    let mut recovered = false;
    let mut unresolved = None;
    while let Some(attempt) = pending
        .try_next()
        .await
        .map_err(|error| error.to_string())?
    {
        if attempt.get_str("state") == Ok("accepted") {
            record_delivery(state, &attempt).await?;
            recovered = true;
        } else {
            unresolved = Some(db::string(&attempt, "_id"));
        }
    }
    if let Some(id) = unresolved {
        return Err(format!(
            "Combined newsletter attempt {id} needs delivery review"
        ));
    }
    Ok(recovered)
}

async fn send_group(
    state: &AppState,
    delivery: &DeliverySettings<'_>,
    recipient: &String,
    attempt: Document,
    send: &mut impl AsyncFnMut(
        &AppState,
        &String,
        &mail::CopyRecipients,
        &str,
        &str,
    ) -> Result<(), String>,
) -> Result<bool, String> {
    let _account_changes = auth::ACCOUNT_CHANGES.read().await;
    if db::collection(&state.web, "sub_account")
        .find_one(delivery.snapshot.clone())
        .projection(doc! {"_id": 1})
        .await
        .map_err(|error| error.to_string())?
        .is_none()
    {
        return Ok(false);
    }
    let id = attempt.get_str("_id").map_err(|error| error.to_string())?;
    let receipt = attempt
        .get_document("receipt")
        .map_err(|error| error.to_string())?;
    let subject = receipt
        .get_str("subject")
        .map_err(|error| error.to_string())?;
    let html = attempt.get_str("html").map_err(|error| error.to_string())?;
    let attempts = db::collection(&state.web, ATTEMPTS);
    // A concurrent scheduler can finish and close an attempt before this worker claims it.
    if db::collection(&state.web, "newsletter_deliveries")
        .find_one(doc! {"_id": id})
        .projection(doc! {"_id": 1})
        .await
        .map_err(|error| error.to_string())?
        .is_some()
    {
        attempts
            .delete_one(doc! {"_id": id, "state": "prepared"})
            .await
            .map_err(|error| error.to_string())?;
        return Ok(true);
    }
    if !lease::allowed() {
        return Err("Mail scheduler lease expired".into());
    }
    let claimed = attempts
        .update_one(
            doc! {"_id": id, "state": "prepared"},
            doc! {"$set": {"state": "attempting"}},
        )
        .write_concern(lease::concern())
        .await
        .map_err(|error| error.to_string())?;
    if claimed.matched_count == 0 {
        return Err(format!(
            "Combined newsletter attempt {id} was already claimed"
        ));
    }
    if !lease::allowed() {
        attempts
            .update_one(
                doc! {"_id": id, "state": "attempting"},
                doc! {"$set": {"state": "prepared"}},
            )
            .write_concern(lease::concern())
            .await
            .map_err(|error| error.to_string())?;
        return Err("Mail scheduler lease expired".into());
    }

    // An SMTP failure can leave acceptance uncertain. Keep the claim for review.
    send(state, recipient, delivery.copies, subject, html)
        .await
        .map_err(|error| {
            format!("Combined newsletter attempt {id} needs delivery review: {error}")
        })?;
    let sent_at = bson::DateTime::now();
    let accepted = attempts
        .update_one(
            doc! {"_id": id, "state": "attempting"},
            doc! {"$set": {"state": "accepted", "sent_at": sent_at}},
        )
        .write_concern(lease::concern())
        .await
        .map_err(|error| error.to_string())?;
    if accepted.matched_count != 1 {
        return Err(format!(
            "Unable to save acceptance of combined newsletter {id}"
        ));
    }
    let mut attempt = attempt;
    attempt.insert("sent_at", sent_at);
    record_delivery(state, &attempt).await?;
    Ok(true)
}

pub(super) async fn deliver(
    state: &AppState,
    delivery: &DeliverySettings<'_>,
    items: &[NewsletterMatch],
    emails: &[String],
    send: &mut impl AsyncFnMut(
        &AppState,
        &String,
        &mail::CopyRecipients,
        &str,
        &str,
    ) -> Result<(), String>,
) -> Result<Option<bool>, String> {
    let attempts = db::collection(&state.web, ATTEMPTS);
    let history = db::collection(&state.web, "newsletter_deliveries");
    let mut rendered = HashMap::new();
    let mut delivered = false;
    for email in emails {
        let mut pending = Vec::new();
        for item in items {
            let Some(mut candidate) = Candidate::from_item(item) else {
                continue;
            };
            if let Some(due) =
                newsletter_delivery_due(&history, delivery.subscription_id, email, item)
                    .await
                    .map_err(|error| {
                        format!("Unable to read newsletter delivery history: {error}")
                    })?
            {
                candidate.change = due.change;
                candidate.source_version = due.source_version_at;
                pending.push(candidate);
            }
        }
        for indexes in product_groups(&pending) {
            let mut members = indexes
                .iter()
                .map(|index| &pending[*index])
                .collect::<Vec<_>>();
            members.sort_by_key(|candidate| &candidate.item.selection_id);
            let item = members[0].item;
            let versions = members
                .iter()
                .map(|candidate| {
                    (
                        &candidate.item.selection_id,
                        candidate.item.observed_at.timestamp_millis(),
                    )
                })
                .collect::<Vec<_>>();
            let group = json!([item.source, item.scrape_run_id, versions]);
            let id = attempt_id(&json!([
                delivery.subscription_id.to_hex(),
                email,
                group,
                delivery.email_settings
            ]));
            let mut attempt = attempts
                .find_one(doc! {"_id": &id})
                .await
                .map_err(|error| error.to_string())?;
            if attempt.is_none() {
                let revisions = members
                    .iter()
                    .map(|member| member.change.is_revision())
                    .collect::<Vec<_>>();
                let cache_key = json!([group, revisions]).to_string();
                if !rendered.contains_key(&cache_key) {
                    let result = render_group(
                        state,
                        &members,
                        delivery.template_config,
                        delivery.email_settings,
                    )
                    .await;
                    let payload = match result {
                        Ok(payload) => Some(payload),
                        Err(error) => {
                            tracing::warn!(%error, provider = item.source, "Using individual newsletter advisories");
                            None
                        }
                    };
                    rendered.insert(cache_key.clone(), payload);
                }
                let Some(payload) = rendered[&cache_key].as_ref() else {
                    continue;
                };
                let mut receipt = doc! {
                    "subscription_id": delivery.subscription_id, "email": email,
                    "source_provider": &item.source, "source_collection": &item.source,
                    "scrape_run_id": item.scrape_run_id.as_deref(),
                    "title": &payload.title, "subject": &payload.subject,
                    "database": &state.cfg.vulnerabilities_database,
                    "is_update": members.iter().all(|candidate| candidate.change.is_revision()),
                    "members": member_receipts(&members),
                };
                if let Some(owner) = delivery.owner {
                    receipt.insert("managed_by_user_id", owner);
                }
                attempt = attempts
                    .find_one_and_update(
                        doc! {"_id": &id},
                        doc! {"$setOnInsert": {
                            "state": "prepared", "receipt": receipt, "html": &payload.html,
                        }},
                    )
                    .upsert(true)
                    .return_document(mongodb::options::ReturnDocument::After)
                    .write_concern(lease::concern())
                    .await
                    .map_err(|error| error.to_string())?;
            }
            let attempt = attempt.ok_or("Combined newsletter plan was not saved")?;
            if !send_group(state, delivery, email, attempt, send).await? {
                return Ok(None);
            }
            delivered = true;
        }
    }
    Ok(Some(delivered))
}

#[cfg(test)]
mod tests;
