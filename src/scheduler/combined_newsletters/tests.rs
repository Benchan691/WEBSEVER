use super::*;
use crate::reviews::search_tests::test_state;
use crate::scheduler::{
    newsletter_receipt, newsletter_source_version, newsletters_tick, text_hash, tick,
};
use crate::subscriptions::NewsletterChange;
use axum::{Json, Router, routing::post};
use std::sync::atomic::{AtomicUsize, Ordering};

fn date(day: i64) -> bson::DateTime {
    bson::DateTime::from_millis(day * 86_400_000)
}

fn advisory(number: usize, source: &str, run: &str, keys: &[&str]) -> NewsletterMatch {
    let cve = format!("CVE-2026-{}", 91000 + number);
    let selection_id = format!("{source}:{cve}");
    let mut document = doc! {
        "_id": &selection_id, "code":cve, "title":"Acme Gateway security update", "severity":"High",
        "source":{"provider":source}, "observed_at": date(2), "published_at": date(2),
        "change_type":"new",
        "details":{
            "description": "Acme released a security update for Gateway.",
            "affected_products":["cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"],
            "scrape_run_id":run, "vendor_advisory_keys":keys,
        },
    };
    if keys.first().is_some_and(|key| key.starts_with("url:")) {
        document
            .get_document_mut("details")
            .unwrap()
            .insert("reference_links", vec![keys[0].trim_start_matches("url:")]);
    }
    NewsletterMatch {
        source: source.to_owned(),
        selection_id,
        document,
        change: NewsletterChange::New,
        first_delivery_allowed: true,
        revision_delivery_allowed: false,
        observed_at: date(2),
        source_version_at: Some(date(2)),
        scrape_run_id: Some(run.to_owned()),
    }
}

fn groups(items: &[NewsletterMatch]) -> Vec<Vec<usize>> {
    let candidates = items
        .iter()
        .filter_map(Candidate::from_item)
        .collect::<Vec<_>>();
    bulletin_groups(&candidates)
}

#[test]
fn grouping_needs_four_distinct_cves_in_one_bulletin_provider_and_scrape() {
    let mut items = (0..4)
        .map(|nr| advisory(nr, "nvd", "run", &["id:bulletin"]))
        .collect::<Vec<_>>();
    assert_eq!(groups(&items), [vec![0, 1, 2, 3]]);
    assert!(groups(&items[..3]).is_empty());

    items[3].document.insert("code", "cve-2026-91000");
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "cve", "run", &["id:bulletin"]);
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "nvd", "other-run", &["id:bulletin"]);
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "nvd", "run", &["id:other-bulletin"]);
    assert!(groups(&items).is_empty());

    items[0].document.insert(
        "cve_ids",
        vec![
            "CVE-2026-91000",
            "CVE-2026-91001",
            "CVE-2026-91002",
            "CVE-2026-91003",
        ],
    );
    assert!(groups(&items[..1]).is_empty());
}

#[test]
fn qualifying_overlap_excludes_ambiguous_advisories_and_equivalent_links_form_one_group() {
    let mut items = (0..4)
        .map(|nr| {
            advisory(
                nr,
                "nvd",
                "run",
                &[
                    "url:https://example.test/bulletin/a",
                    "url:https://example.test/bulletin/b",
                ],
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(groups(&items), [vec![0, 1, 2, 3]]);
    items[3] = advisory(3, "nvd", "run", &["url:https://example.test/bulletin/a"]);
    items.push(advisory(
        4,
        "nvd",
        "run",
        &["url:https://example.test/bulletin/b"],
    ));
    assert!(groups(&items).is_empty());
}

fn subscription(emails: &[&str], after: bson::DateTime) -> Document {
    let filters = json!({
        "sources":["nvd"], "status":["High"],
        "vendor_product_filter":{"enabled":true,"rows":[{"vendor":"Acme","product":"Gateway"}]},
    });
    doc! {
        "_id": ObjectId::new(), "emails": emails,
        "newsletter_profile": {
            "enabled":true, "combine_related_cves":true, "filters":db::json_doc(&filters).unwrap(),
            "filters_hash":text_hash(&json!({"enabled":true,"filters":filters})),
            "delivery_cursor":after.try_to_rfc3339_string().unwrap(),
            "email_settings":{"subject":"[Fixture] {{source_collection}} {{title}}"},
        },
    }
}

async fn stub_model(
    content: &'static str,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    std::sync::Arc<AtomicUsize>,
) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let router = Router::new().route(
        "/chat/completions",
        post(move || {
            let count = count.clone();
            async move {
                count.fetch_add(1, Ordering::Relaxed);
                Json(json!({"choices":[{"message":{"content":content}}]}))
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, server, calls)
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for an isolated replica set"]
async fn running_scrape_waits_and_invalid_ai_falls_back_to_matching_individual_advisories() {
    let mut state = test_state().await;
    let (model, server, calls) = stub_model("{}").await;
    state.cfg.file =
        json!({"newsletter":{"cve_grouping_enabled":true},"enriched":{"llm_base_url":model}});
    let mut sub = subscription(&["customer@example.test"], date(1));
    sub.get_document_mut("newsletter_profile")
        .unwrap()
        .remove("combine_related_cves");
    let id = sub.get_object_id("_id").unwrap();
    let subs = db::collection(&state.web, "sub_account");
    subs.insert_one(&sub).await.unwrap();
    let news = db::collection(&state.vuln, "news");
    let runs = db::collection(&state.vuln, "news_scrape_runs");
    runs.insert_one(doc! {"_id":"run","provider":"nvd","status":"running"})
        .await
        .unwrap();
    let mut rows = (0..5)
        .map(|nr| advisory(nr, "nvd", "run", &["id:bulletin"]).document)
        .collect::<Vec<_>>();
    rows[4].insert("title", "Acme Console security update");
    let console = rows[4].get_document_mut("details").unwrap();
    console.insert(
        "description",
        "Acme released a security update for Console.",
    );
    console.insert(
        "affected_products",
        vec!["cpe:2.3:a:acme:console:1.0:*:*:*:*:*:*:*"],
    );
    news.insert_many(&rows[..2]).await.unwrap();
    let sends = std::sync::Mutex::new(Vec::new());
    newsletters_tick(&state, &sub, async |_, _, _, title, _| {
        sends.lock().unwrap().push(title.to_owned());
        Ok(())
    })
    .await;
    assert!(sends.lock().unwrap().is_empty());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let still_waiting = subs.find_one(doc! {"_id":id}).await.unwrap().unwrap();
    assert_eq!(
        still_waiting
            .get_document("newsletter_profile")
            .unwrap()
            .get_str("delivery_cursor"),
        sub.get_document("newsletter_profile")
            .unwrap()
            .get_str("delivery_cursor"),
    );

    subs.update_one(
        doc! {"_id":id},
        doc! {
            "$set":{"newsletter_profile.combine_related_cves":true},
        },
    )
    .await
    .unwrap();
    news.insert_many(&rows[2..]).await.unwrap();
    runs.update_one(
        doc! {"_id":"run"},
        doc! {"$set": {"status":"completed","finished_at":date(4)}},
    )
    .await
    .unwrap();
    let saved = subs.find_one(doc! {"_id":id}).await.unwrap().unwrap();
    let after = chrono::DateTime::from_timestamp_millis(date(3).timestamp_millis()).unwrap();
    let first_page = crate::subscriptions::match_finished_scrapes(
        &state,
        &db::bson_json(&saved)["newsletter_profile"],
        after,
        None,
        1,
    )
    .await
    .unwrap();
    assert_eq!(
        first_page.items.len(),
        4,
        "the matching members of a finished scrape stay together"
    );
    newsletters_tick(&state, &saved, async |_, _, _, title, _| {
        sends.lock().unwrap().push(title.to_owned());
        Ok(())
    })
    .await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let titles = sends.into_inner().unwrap();
    assert_eq!(titles.len(), 4);
    assert!(!titles.iter().any(|title| title.contains("91004")));
    assert_eq!(
        db::collection(&state.web, "newsletter_deliveries")
            .count_documents(doc! {})
            .await
            .unwrap(),
        4
    );

    let mut unconfigured = subscription(&["legacy@example.test"], date(1));
    unconfigured
        .get_document_mut("newsletter_profile")
        .unwrap()
        .remove("combine_related_cves");
    subs.insert_one(&unconfigured).await.unwrap();
    let individual_sends = AtomicUsize::new(0);
    newsletters_tick(&state, &unconfigured, async |_, _, _, _, _| {
        individual_sends.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
    .await;
    assert_eq!(individual_sends.load(Ordering::Relaxed), 4);
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "legacy subscriptions do not call AI"
    );
    state.web.drop().await.unwrap();
    server.abort();
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
async fn scrape_matching_keeps_legacy_records_and_complete_timestamp_boundaries() {
    let state = test_state().await;
    let sub = subscription(&["customer@example.test"], date(1));
    let config = db::bson_json(&sub);
    let profile = &config["newsletter_profile"];
    let mut legacy = advisory(0, "nvd", "unused", &[]).document;
    legacy
        .get_document_mut("details")
        .unwrap()
        .remove("scrape_run_id");
    let mut documents = vec![legacy];
    for (number, run) in ["orphan", "other-provider", "running", "a-failed"]
        .into_iter()
        .enumerate()
    {
        documents.push(advisory(number + 1, "nvd", run, &["id:bulletin"]).document);
    }
    documents.extend(
        (5..9).map(|number| advisory(number, "nvd", "b-completed", &["id:bulletin"]).document),
    );
    db::collection(&state.vuln, "news")
        .insert_many(documents)
        .await
        .unwrap();
    db::collection(&state.vuln, "news_scrape_runs")
        .insert_many([
            doc! {"_id":"other-provider","provider":"cve","status":"completed","finished_at":date(3)},
            doc! {"_id":"running","provider":"nvd","status":"running"},
            doc! {"_id":"a-failed","provider":"nvd","status":"failed","finished_at":date(3)},
            doc! {"_id":"b-completed","provider":"nvd","status":"completed","finished_at":date(3)},
        ])
        .await
        .unwrap();

    let find = async |after_day| {
        crate::subscriptions::match_finished_scrapes(
            &state,
            profile,
            chrono::DateTime::from_timestamp_millis(date(after_day).timestamp_millis()).unwrap(),
            None,
            1,
        )
        .await
        .unwrap()
    };
    let legacy = find(1).await;
    assert_eq!(
        legacy
            .items
            .iter()
            .map(|item| item.selection_id.as_str())
            .collect::<Vec<_>>(),
        [
            "nvd:CVE-2026-91000",
            "nvd:CVE-2026-91001",
            "nvd:CVE-2026-91002"
        ]
    );
    assert!(legacy.items.iter().all(|item| item.scrape_run_id.is_none()));
    assert_eq!(legacy.last_scanned_at, date(2).try_to_rfc3339_string().ok());

    let finished = find(2).await;
    assert_eq!(
        finished.last_scanned_at,
        date(3).try_to_rfc3339_string().ok()
    );
    assert_eq!(finished.items.len(), 5);
    assert_eq!(finished.items[0].selection_id, "nvd:CVE-2026-91004");
    assert!(finished.items[0].scrape_run_id.is_none());
    assert!(
        finished.items[1..]
            .iter()
            .all(|item| item.scrape_run_id.as_deref() == Some("b-completed"))
    );
    state.web.drop().await.unwrap();
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for an isolated replica set"]
async fn grouping_counts_only_due_items_and_recovers_an_accepted_email() {
    let mut state = test_state().await;
    let (model, server, calls) = stub_model(r#"{"title":"Gateway security update","overview":"Acme released security fixes for Gateway."}"#).await;
    state.cfg.file =
        json!({"newsletter":{"cve_grouping_enabled":true},"enriched":{"llm_base_url":model}});
    let first = "first@example.test";
    let second = "second@example.test";
    let sub = subscription(&[first, second], date(1));
    let id = sub.get_object_id("_id").unwrap();
    let subs = db::collection(&state.web, "sub_account");
    subs.insert_one(&sub).await.unwrap();
    let rows = (0..4)
        .map(|nr| advisory(nr, "nvd", "run", &["id:bulletin"]))
        .collect::<Vec<_>>();
    db::collection(&state.vuln, "news")
        .insert_many(rows.iter().map(|row| &row.document))
        .await
        .unwrap();
    db::collection(&state.vuln, "news_scrape_runs")
        .insert_one(doc! {
            "_id":"run","provider":"nvd","status":"completed","finished_at":date(3),
        })
        .await
        .unwrap();
    let history = db::collection(&state.web, "newsletter_deliveries");
    let members: Vec<_> = rows
        .iter()
        .map(|candidate| Candidate::from_item(candidate).unwrap())
        .collect();
    db::collection(&state.web, ATTEMPTS)
        .insert_one(doc! {
            "_id":"acknowledged-before-restart", "state":"accepted", "sent_at":date(4),
            "receipt": {
                "subscription_id":id,"email":first,"source_collection":"nvd",
                "members":member_receipts(&members.iter().collect::<Vec<_>>()),
            },
        })
        .await
        .unwrap();
    history
        .insert_one(doc! {
            "subscription_id":id,"email":second,"source_collection":"nvd",
            "selection_id": &rows[0].selection_id,"sent_at":date(4),
        })
        .await
        .unwrap();

    let sent = std::sync::Mutex::new(Vec::new());
    newsletters_tick(&state, &sub, async |_, recipient, _, _, _| {
        sent.lock().unwrap().push(recipient.clone());
        Ok(())
    })
    .await;
    assert_eq!(sent.into_inner().unwrap(), vec![second.to_owned(); 3]);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        history.count_documents(doc! {"email":first}).await.unwrap(),
        1
    );
    assert_eq!(
        db::collection(&state.web, ATTEMPTS)
            .count_documents(doc! {})
            .await
            .unwrap(),
        0
    );
    let mut revision = advisory(0, "nvd", "next-run", &["id:bulletin"]);
    revision.observed_at = date(5);
    revision.change = NewsletterChange::RevisedAt(date(5));
    revision.revision_delivery_allowed = true;
    let prior = newsletter_receipt(&history, id, first, &revision)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(newsletter_source_version(&prior), Some(date(2)));
    assert_eq!(
        newsletter_delivery_due(&history, id, first, &revision)
            .await
            .unwrap()
            .unwrap()
            .change,
        NewsletterChange::RevisedAt(date(5)),
    );
    newsletters_tick(&state, &sub, async |_, _, _, _, _| {
        panic!("Re-running an accepted delivery must never send again")
    })
    .await;
    assert_eq!(
        history.count_documents(doc! {"email":first}).await.unwrap(),
        1
    );
    state.web.drop().await.unwrap();
    server.abort();
}

#[tokio::test]
#[ignore = "controlled Mac run with fixture MongoDB, local AI and Mailpit"]
async fn controlled_fixture_sends_one_hkcert_email_to_mailpit() {
    assert_eq!(std::env::var("SMTP_HOST").as_deref(), Ok("127.0.0.1"));
    assert_eq!(std::env::var("SMTP_PORT").as_deref(), Ok("11025"));
    let fixture = std::env::var("CVE_NEWSLETTER_FIXTURE_DB").unwrap();
    assert!(fixture.starts_with("newsletter_fixture_"));
    let mut state = test_state().await;
    state.vuln = state.vuln.client().database(&fixture);
    state.web = state.vuln.client().database(&format!("{fixture}_web"));
    state.cfg.web_database = state.web.name().to_owned();
    state.cfg.vulnerabilities_database = fixture;
    state.cfg.file = json!({
        "newsletter":{"cve_grouping_enabled":true},
        "enriched":{"llm_base_url":"http://127.0.0.1:19081/v1","llm_model":"mac-test-model"}
    });
    let recipient = format!(
        "newsletter-fixture-{}@example.test",
        ObjectId::new().to_hex()
    );
    let sub = subscription(&[recipient.as_str()], date(1));
    db::collection(&state.web, "sub_account")
        .insert_one(sub)
        .await
        .unwrap();

    tick(&state).await;

    let deliveries = db::collection(&state.web, "newsletter_deliveries");
    let rows = deliveries
        .find(doc! {"email":&recipient})
        .await
        .unwrap()
        .try_collect::<Vec<_>>()
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "the fixture sends one physical email");
    assert_eq!(rows[0].get_array("members").unwrap().len(), 4);
    assert!(
        rows[0]
            .get_str("subject")
            .unwrap()
            .starts_with("[Fixture] nvd ")
    );
    let mail: Value = state
        .http
        .get("http://127.0.0.1:18025/api/v1/search")
        .query(&[("query", format!("to:{recipient}"))])
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let messages = mail["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1, "Mailpit captured one email");
    let message_id = messages[0]["ID"].as_str().unwrap();
    let message: Value = state
        .http
        .get(format!(
            "http://127.0.0.1:18025/api/v1/message/{message_id}"
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let html = message["HTML"].as_str().unwrap();
    for number in 91000..91004 {
        assert!(html.contains(&format!("CVE-2026-{number}")));
    }
    assert!(!html.contains("CVE-2026-91004"));
    assert!(html.contains("Affected systems") && html.contains("Recommendation"));
    assert!(html.contains("security.example.test"));
    println!("Mailpit message {message_id} for {recipient}");
    state.web.drop().await.unwrap();
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for disposable test state"]
async fn combined_email_keeps_all_advisory_rows_beyond_the_ai_input_limit() {
    let mut state = test_state().await;
    let (model, server, calls) = stub_model(
        r#"{"title":"Gateway security update","overview":"Acme released security fixes for Gateway."}"#,
    )
    .await;
    state.cfg.file = json!({"enriched":{"llm_base_url":model}});
    let rows = (0..10)
        .map(|number| advisory(number, "nvd", "run", &["id:bulletin"]))
        .collect::<Vec<_>>();
    let candidates = rows
        .iter()
        .map(|row| Candidate::from_item(row).unwrap())
        .collect::<Vec<_>>();
    let members = candidates.iter().collect::<Vec<_>>();
    let mail = render_group(&state, &members, &Value::Null, &Value::Null)
        .await
        .unwrap();
    let table = mail
        .html
        .split_once("<table>")
        .unwrap()
        .1
        .split_once("</table>")
        .unwrap()
        .0;
    assert_eq!(table.matches("<tr>").count(), 11);
    assert!(table.contains("CVE-2026-91009"));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    server.abort();
}
