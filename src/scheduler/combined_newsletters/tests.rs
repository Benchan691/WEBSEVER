use super::*;
use crate::reviews::search_tests::test_state;
use crate::scheduler::{
    newsletter_receipt, newsletter_source_version, newsletters_tick, text_hash, tick,
};
use crate::subscriptions::NewsletterChange;
use axum::{Json, Router, http::StatusCode, routing::post};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const VALID_SUMMARY: &str = r#"{"overview":"Acme Gateway has several reported security updates.","impacts":[],"affected_systems":["Acme Gateway"]}"#;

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
        product_match: Some(NewsletterProductMatch {
            row_index: 0,
            product: "Gateway".to_owned(),
        }),
    }
}

fn groups(items: &[NewsletterMatch]) -> Vec<Vec<usize>> {
    let candidates = items
        .iter()
        .filter_map(Candidate::from_item)
        .collect::<Vec<_>>();
    product_groups(&candidates)
}

#[test]
fn grouping_needs_four_distinct_cves_in_one_product_row_provider_and_scrape() {
    let mut items = (0..4)
        .map(|nr| advisory(nr, "nvd", "run", &["id:bulletin"]))
        .collect::<Vec<_>>();
    items[3] = advisory(3, "nvd", "run", &["id:different-bulletin"]);
    assert_eq!(groups(&items), [vec![0, 1, 2, 3]]);
    assert!(groups(&items[..3]).is_empty());

    items[3].document.insert("code", "cve-2026-91000");
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "cve", "run", &["id:bulletin"]);
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "nvd", "other-run", &["id:bulletin"]);
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "nvd", "run", &[]);
    items[3].product_match.as_mut().unwrap().row_index = 1;
    assert!(groups(&items).is_empty());
    items[3].product_match = None;
    assert!(groups(&items).is_empty());
    items[3] = advisory(3, "nvd", "run", &[]);
    items[3].scrape_run_id = None;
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
fn product_rows_form_separate_groups_even_when_a_bulletin_covers_both() {
    let items = (0..8)
        .map(|number| {
            let mut item = advisory(number, "nvd", "run", &["id:shared-bulletin"]);
            item.product_match.as_mut().unwrap().row_index = number % 2;
            item
        })
        .collect::<Vec<_>>();
    assert_eq!(groups(&items), [vec![0, 2, 4, 6], vec![1, 3, 5, 7]]);
}

#[test]
fn cve_org_records_with_bare_codes_can_group() {
    let items = (0..4)
        .map(|number| {
            let mut item = advisory(number, "cve", "run", &[]);
            item.document
                .insert("code", format!("2026-{}", 91000 + number));
            item
        })
        .collect::<Vec<_>>();
    assert_eq!(groups(&items), [vec![0, 1, 2, 3]]);
}

fn subscription(emails: &[&str], after: bson::DateTime) -> Document {
    subscription_with_filters(
        emails,
        after,
        json!({
            "sources":["nvd"], "status":["High"],
            "vendor_product_filter":{"enabled":true,"rows":[{"vendor":"Acme","product":"Gateway"}]},
        }),
    )
}

fn subscription_with_filters(emails: &[&str], after: bson::DateTime, filters: Value) -> Document {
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

async fn test_model(
    content: Option<&'static str>,
) -> (String, tokio::task::JoinHandle<()>, Arc<Mutex<Vec<Value>>>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let received = calls.clone();
    let client = reqwest::Client::new();
    let router = Router::new().route(
        "/chat/completions",
        post(move |Json(payload): Json<Value>| {
            let received = received.clone();
            let client = client.clone();
            async move {
                received.lock().unwrap().push(payload.clone());
                if let Some(content) = content {
                    return Ok((
                        StatusCode::OK,
                        Json(json!({"choices":[{"message":{"content":content}}]})),
                    ));
                }
                let response = client
                    .post("http://127.0.0.1:19081/v1/chat/completions")
                    .json(&payload)
                    .send()
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let status = response.status();
                let result: Value = response.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
                Ok::<_, StatusCode>((status, Json(result)))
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
    let (model, server, calls) = test_model(Some("{}")).await;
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
    assert!(calls.lock().unwrap().is_empty());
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
    assert_eq!(calls.lock().unwrap().len(), 1);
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
        calls.lock().unwrap().len(),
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
    let (model, server, calls) = test_model(Some(VALID_SUMMARY)).await;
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
    assert!(calls.lock().unwrap().is_empty());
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

fn require_local_smtp() {
    assert_eq!(std::env::var("SMTP_HOST").as_deref(), Ok("127.0.0.1"));
    assert_eq!(std::env::var("SMTP_PORT").as_deref(), Ok("11025"));
}

async fn mac_fixture_state() -> AppState {
    require_local_smtp();
    let fixture = std::env::var("CVE_NEWSLETTER_FIXTURE_DB").unwrap();
    assert!(fixture.starts_with("newsletter_fixture_"));
    let mut state = test_state().await;
    state.vuln = state.vuln.client().database(&fixture);
    state.web = state.vuln.client().database(&format!("{fixture}_web"));
    state.cfg.web_database = state.web.name().to_owned();
    state.cfg.vulnerabilities_database = fixture;
    state.cfg.file = json!({
        "newsletter":{
            "cve_grouping_enabled":true,
            "ai_context_tokens":8192,
            "ai_tokenizer_url":"http://127.0.0.1:19080/tokenize",
        },
        "enriched":{"llm_base_url":"http://127.0.0.1:19081/v1","llm_model":"mac-test-model"}
    });
    state
}

async fn mailpit_message_ids(state: &AppState, recipient: &str) -> Vec<String> {
    let response: Value = state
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
    response["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["ID"].as_str().unwrap().to_owned())
        .collect()
}

async fn mailpit_html(state: &AppState, message_id: &str) -> String {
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
    message["HTML"].as_str().unwrap().to_owned()
}

fn assert_cve_list(html: &str, numbers: impl IntoIterator<Item = usize>) {
    for number in numbers {
        assert_eq!(
            html.matches(&format!("<li>CVE-2026-{number}</li>")).count(),
            1
        );
    }
    assert!(!html.contains("<table"));
}

#[tokio::test]
#[ignore = "controlled Mac run with fixture MongoDB, local AI and Mailpit"]
async fn controlled_fixture_sends_one_hkcert_email_to_mailpit() {
    let state = mac_fixture_state().await;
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
    let messages = mailpit_message_ids(&state, &recipient).await;
    assert_eq!(messages.len(), 1, "Mailpit captured one email");
    let message_id = &messages[0];
    let html = mailpit_html(&state, message_id).await;
    assert_cve_list(&html, 91000..91004);
    assert!(!html.contains("CVE-2026-91004"));
    assert!(html.contains("Affected system") && html.contains("Impact"));
    println!("Mailpit message {message_id} for {recipient}");
    state.web.drop().await.unwrap();
}

#[tokio::test]
#[ignore = "controlled Mac run with a seeded NVD fixture, local AI and Mailpit"]
async fn controlled_nvd_linux_batch_sends_one_email_to_mailpit() {
    let state = mac_fixture_state().await;
    let recipient = format!("newsletter-linux-{}@example.test", ObjectId::new().to_hex());
    let sub = subscription_with_filters(
        &[&recipient],
        date(1),
        json!({
            "sources":["nvd"],"include_unknown":true,
            "vendor_product_filter":{"enabled":true,"rows":[{"vendor":"Linux","product":"Linux Kernel"}]},
        }),
    );
    db::collection(&state.web, "sub_account")
        .insert_one(sub)
        .await
        .unwrap();
    tick(&state).await;
    tick(&state).await;

    let receipts = db::collection(&state.web, "newsletter_deliveries")
        .find(doc! {"email":&recipient})
        .await
        .unwrap()
        .try_collect::<Vec<_>>()
        .await
        .unwrap();
    let messages = mailpit_message_ids(&state, &recipient).await;
    assert_eq!(
        (receipts.len(), messages.len()),
        (1, 1),
        "expected one receipt and one Mailpit message for {recipient}"
    );
    assert_eq!(receipts[0].get_array("members").unwrap().len(), 5);
    assert_eq!(receipts[0].get_str("source_provider"), Ok("nvd"));
    let message_id = &messages[0];
    let html = mailpit_html(&state, message_id).await;
    assert_cve_list(&html, [146234, 146237, 146238, 146239, 146240]);
    assert!(html.contains("Linux Kernel security updates (5 CVEs)"));
    println!("Mailpit message {message_id} for {recipient}");
    state.web.drop().await.unwrap();
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI and loopback Mailpit"]
async fn large_product_groups_send_complete_cve_lists_with_one_bounded_ai_request() {
    require_local_smtp();
    let live_model = std::env::var("NEWSLETTER_TEST_USE_MAC_MODEL").as_deref() == Ok("1");
    let (model, server, calls) = test_model((!live_model).then_some(VALID_SUMMARY)).await;
    for (iteration, count) in [20, 21, 100].into_iter().enumerate() {
        let mut state = test_state().await;
        state.cfg.file = json!({
            "newsletter":{"cve_grouping_enabled":true,"ai_context_tokens":8192},
            "enriched":{"llm_base_url":model,"llm_model":"mac-test-model"},
        });
        if live_model {
            state.cfg.file["newsletter"]["ai_tokenizer_url"] =
                json!("http://127.0.0.1:19080/tokenize");
        }
        let recipient = format!(
            "newsletter-{count}-{}@example.test",
            ObjectId::new().to_hex()
        );
        let sub = subscription(&[&recipient], date(1));
        db::collection(&state.web, "sub_account")
            .insert_one(sub)
            .await
            .unwrap();
        let mut documents = Vec::new();
        for number in 0..count {
            let mut row = advisory(number, "nvd", "run", &[]).document;
            let details = row.get_document_mut("details").unwrap();
            details.remove("vendor_advisory_keys");
            details.insert(
                "description",
                format!(
                    "Acme Gateway update {number}. {}",
                    "Install the supported release. ".repeat(25)
                ),
            );
            row.insert("cve_ids", vec![format!("cve-2026-{}", 91000 + number)]);
            documents.push(row);
        }
        db::collection(&state.vuln, "news")
            .insert_many(documents)
            .await
            .unwrap();
        db::collection(&state.vuln, "news_scrape_runs")
            .insert_one(
                doc! {"_id":"run","provider":"nvd","status":"completed","finished_at":date(3)},
            )
            .await
            .unwrap();

        tick(&state).await;
        tick(&state).await;
        let receipts = db::collection(&state.web, "newsletter_deliveries")
            .find(doc! {"email":&recipient})
            .await
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].get_array("members").unwrap().len(), count);
        let messages = mailpit_message_ids(&state, &recipient).await;
        assert_eq!(messages.len(), 1);
        assert_cve_list(
            &mailpit_html(&state, &messages[0]).await,
            91000..91000 + count,
        );
        let request = {
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), iteration + 1);
            calls[iteration].clone()
        };
        assert_eq!(request["max_tokens"], 1_024);
        assert_eq!(
            request["response_format"]["schema"]["required"],
            json!(["overview", "impacts", "affected_systems"])
        );
        let input =
            json!({"messages":request["messages"],"response_format":request["response_format"]})
                .to_string();
        let cost = if live_model {
            let reply: Value = state
                .http
                .post("http://127.0.0.1:19080/tokenize")
                .json(&json!({"content":input,"add_special":false,"parse_special":false}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            reply["tokens"].as_array().unwrap().len()
        } else {
            input.len()
        };
        assert!(cost <= 6_144);
        println!(
            "{count} CVEs, one summary request with input cost {cost} and one Mailpit message {}",
            messages[0],
        );
        state.web.drop().await.unwrap();
    }
    server.abort();
}
