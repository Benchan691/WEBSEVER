use super::*;
use axum::{body::to_bytes, http::HeaderMap};
use mongodb::{Client, bson::oid::ObjectId};
use std::{path::PathBuf, sync::Arc};

#[test]
fn article_identifiers_are_not_cves_and_full_text_is_searchable() {
    let mut document = doc! {
        "_id":"the_hacker_news:2026-12345-example-research",
        "code":"2026-12345-example-research",
        "title":"Security research",
        "source":{"provider":"the_hacker_news"},
        "details":{"content":"Complete article text beyond the RSS summary."},
    };
    assert_eq!(cve_id(&document), "");
    let normalized = normalized_document(&document);
    assert_eq!(
        normalized["description"],
        "Complete article text beyond the RSS summary."
    );
    assert!(normalized.get("severity").is_none());
    document.insert("cve_ids", vec!["CVE-2026-12345"]);
    assert_eq!(cve_id(&document), "CVE-2026-12345");
}

#[tokio::test]
#[ignore = "requires REVIEW_SEARCH_TEST_MONGO_URI for a disposable database"]
async fn the_hacker_news_search_selection_and_subscription_matching() {
    let uri = std::env::var("REVIEW_SEARCH_TEST_MONGO_URI").unwrap();
    let client = Client::with_uri_str(&uri).await.unwrap();
    let database = client.database(&format!("the_hacker_news_test_{}", ObjectId::new()));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let state = AppState {
        vendor_filter: None,
        cfg: crate::config::Config {
            root: root.clone(),
            file: json!({}),
            mongo_uri: uri,
            web_database: database.name().into(),
            vulnerabilities_database: database.name().into(),
            vulnerabilities_collection: "news".into(),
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
    let now = Utc::now();
    let observed = mongodb::bson::DateTime::from_millis(now.timestamp_millis());
    let news = db::collection(&database, "news");
    news.insert_many([
        doc! {"_id":"the_hacker_news:2026-11-first-story", "code":"2026-11-first-story", "title":"First article", "source":{"provider":"the_hacker_news"}, "observed_at":observed, "cve_ids":["CVE-2026-12345"], "details":{"content":"Full article about literal Widget+ research."}},
        doc! {"_id":"the_hacker_news:2026-11-second-story", "code":"2026-11-second-story", "title":"Second article", "source":{"provider":"the_hacker_news"}, "observed_at":observed, "cve_ids":["CVE-2026-12345"], "details":{"content":"Another report about the same vulnerability."}},
        doc! {"_id":"the_hacker_news:2026-11-news-without-cves", "code":"2026-11-news-without-cves", "title":"Campaign research", "source":{"provider":"the_hacker_news"}, "observed_at":observed, "details":{"content":"Campaign research with no CVE."}},
        doc! {"_id":"nvd:2026-12345", "code":"2026-12345", "source":{"provider":"nvd"}, "severity":"High", "observed_at":observed},
    ]).await.unwrap();
    async fn api(state: &AppState, path: &str, body: Value) -> Value {
        let ctx = ReqCtx {
            method: Method::POST,
            path: path.into(),
            query: vec![],
            headers: HeaderMap::new(),
            body: vec![],
            json: body,
            form: HashMap::new(),
            user: None,
        };
        let response = handle(state, &ctx).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    let filters = json!({"source_provider":"the_hacker_news", "status":["Critical"]});
    let result = api(&state, "/api/reviews/search", filters.clone()).await;
    assert_eq!(result["total"], 3);
    let literal = api(
        &state,
        "/api/reviews/search",
        json!({"source_provider":"the_hacker_news", "search":"Widget+"}),
    )
    .await;
    assert_eq!(literal["total"], 1);
    assert_eq!(
        literal["data"][0]["document"]["description"],
        "Full article about literal Widget+ research."
    );
    let selected = api(
        &state,
        "/api/reviews/auto-select",
        json!({"source_provider":"the_hacker_news", "count":5}),
    )
    .await;
    assert_eq!(selected["matched"], 3);
    assert_eq!(selected["selected"], 3); // Same-CVE coverage and news without CVEs remain distinct.
    let profile = json!({"enabled":true,"filters":{"sources":["the_hacker_news"],"status":["Critical"],"time_window":"all","vendor_product_filter":{"enabled":false}}});
    let batch = crate::subscriptions::match_profile_after(
        &state,
        &profile,
        now - chrono::Duration::hours(1),
        None,
        100,
    )
    .await
    .unwrap();
    assert_eq!(batch.items.len(), 3);
    assert!(
        batch
            .items
            .iter()
            .all(|item| item.source == "the_hacker_news")
    );
    database.drop().await.unwrap();
}
