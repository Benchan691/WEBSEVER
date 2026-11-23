use super::*;

#[test]
fn full_article_and_source_metadata_render_without_inferred_advisory_fields() {
    let record: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/the_hacker_news.json")).unwrap();
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["template_key"], "the_hacker_news");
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
    assert!(html.contains("The complete second paragraph"));
    assert!(html.contains("Example Researcher"));
    assert!(!html.contains("Severity:"));
    assert!(!html.contains("Refer to the vendor guidance"));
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
