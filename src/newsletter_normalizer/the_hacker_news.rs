use super::*;

#[test]
fn full_article_is_preserved_and_digest_uses_the_publisher_summary() {
    let record: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/the_hacker_news.json")).unwrap();
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["template_key"], "the_hacker_news");
    assert_eq!(newsletter["digest_category"], "Cybersecurity news");
    assert_eq!(newsletter["overview"], record["details"]["content"]);
    assert_eq!(newsletter["overview_blocks"].as_array().unwrap().len(), 2);
    assert_eq!(newsletter["cves"], record["cve_ids"]);
    assert_eq!(newsletter["show_severity"], false);
    assert_eq!(newsletter["show_affected"], false);
    assert_eq!(newsletter["show_recommendations"], false);
    assert_eq!(newsletter["cvss"], "");
    assert!(
        newsletter["table"]["rows"]
            .as_array()
            .unwrap()
            .contains(&json!(["Author", "Example Researcher"]))
    );
    let env = crate::view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    let html = env
        .get_template(template_name("the_hacker_news"))
        .unwrap()
        .render(json!({"newsletter":newsletter}))
        .unwrap();
    assert!(html.contains("The Hacker News"));
    assert!(html.contains("A truncated RSS summary..."));
    assert!(!html.contains("The complete second paragraph"));
    assert!(html.contains("Example Researcher"));
    assert!(html.contains("Read the original article"));
    assert!(html.contains("Updated (UTC)"));
    assert!(!html.contains("Severity:"));
    assert!(!html.contains("Refer to the vendor guidance"));
}

#[test]
fn bleepingcomputer_renders_rss_metadata_and_uses_the_existing_editor_order() {
    let published = "2026-11-23T13:22:00Z";
    let article = "https://www.bleepingcomputer.com/news/security/example/";
    let record = json!({
        "title":"Example Vendor ships an update",
        "published_at":published,
        "updated_at":published,
        "cve_ids":["CVE-2026-12345", "CVE-2026-23456"],
        "source":{"provider":"bleepingcomputer", "detail_url":article},
        "severity":"Critical",
        "details":{
            "summary":"The RSS summary describes the changes.",
            "author":"Example Reporter",
            "categories":["Security", "Software"],
            "affected_products":["Invented product"],
        },
    });
    let config = json!({"common":{"subject":"{{title}}", "footer":"Sample footer"},
        "sources":{"bleepingcomputer":{"fields":["title", "collection", "table", "overview", "cves", "references"]}}});
    let newsletter = normalize(&record, "bleepingcomputer", &config);
    assert_eq!(newsletter["template_key"], "bleepingcomputer");
    assert_eq!(newsletter["subject"], record["title"]);
    assert_eq!(newsletter["overview"], record["details"]["summary"]);
    assert_eq!(newsletter["article_url"], article);
    assert_eq!(newsletter["cves"], record["cve_ids"]);
    let env = crate::view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    let html = env
        .get_template(template_name("bleepingcomputer"))
        .unwrap()
        .render(json!({"newsletter":newsletter}))
        .unwrap();
    assert!(html.contains("BleepingComputer"));
    assert!(html.contains("Security, Software"));
    assert!(html.contains("Sample footer"));
    assert!(html.contains("CVEs mentioned"));
    assert_eq!(html.replace("&#x2f;", "/").matches(article).count(), 1);
    assert!(html.find("Example Reporter").unwrap() < html.find("The RSS summary").unwrap());
    assert!(!html.contains("Updated (UTC)"));
    assert!(!html.contains("Invented product"));
    assert!(!html.contains("Critical"));
}

#[test]
fn digest_excerpt_without_a_summary_is_bounded_at_a_unicode_boundary() {
    let content = format!("{} private full-article ending", "é".repeat(300));
    let record = json!({"details":{"content":content}});
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["overview"], content);
    assert_eq!(
        newsletter["article_excerpt"],
        format!("{}…", "é".repeat(280))
    );
}

#[test]
fn articles_without_cves_and_plain_text_markup_are_supported() {
    let record = json!({
        "title":"Campaign news",
        "source":{"provider":"the_hacker_news"},
        "details":{"content":"<script>alert(1)</script>\nResearch & findings", "reference_links":["javascript:alert(1)"]}
    });
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["cves"], json!([]));
    assert_eq!(newsletter["references"], json!([]));
    let env = crate::view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    let html = env
        .get_template(template_name("the_hacker_news"))
        .unwrap()
        .render(json!({"newsletter":newsletter}))
        .unwrap();
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("Research &amp; findings"));
}
