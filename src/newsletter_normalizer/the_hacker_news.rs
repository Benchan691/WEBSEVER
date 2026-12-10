use super::*;

fn render(source: &str, newsletter: &Value) -> String {
    crate::view::environment(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
        .get_template(template_name(source))
        .unwrap()
        .render(json!({"newsletter": newsletter}))
        .unwrap()
}

#[test]
fn older_articles_use_the_publisher_excerpt_and_keep_their_source() {
    let record: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/the_hacker_news.json")).unwrap();
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["template_key"], "the_hacker_news");
    assert_eq!(newsletter["digest_category"], "Cybersecurity news");
    assert_eq!(newsletter["overview"], record["details"]["summary"]);
    assert_eq!(newsletter["cves"], record["cve_ids"]);
    assert_eq!(newsletter["show_severity"], false);
    assert_eq!(newsletter["show_affected"], false);
    assert_eq!(newsletter["show_recommendations"], false);
    assert_eq!(newsletter["cvss"], "");
    let html = render("the_hacker_news", &newsletter);
    assert!(html.contains("The Hacker News"));
    assert!(html.contains("A truncated RSS summary..."));
    assert!(!html.contains("The complete second paragraph"));
    assert!(html.contains("example-research.html"));
    assert!(!html.contains("Severity:"));
    assert!(!html.contains("Refer to the vendor guidance"));
}

#[test]
fn normalized_news_uses_hkcert_sections_and_keeps_the_publisher() {
    for (source, publisher) in [
        ("the_hacker_news", "The Hacker News"),
        ("bleepingcomputer", "BleepingComputer"),
    ] {
        let record = json!({
            "title":"Example Gateway update",
            "cve_ids":["CVE-2026-12345"],
            "source":{"provider":source, "detail_url":"https://example.test/article"},
            "severity":"Critical",
            "details":{
                "intro":"A security update for Example Gateway is available.",
                "summary":"Normalized overview.",
                "source_summary":"Original publisher excerpt.",
                "content":"Original article text.",
                "ai_normalization":{"version":1},
                "table":[{"name":"Example Gateway"}],
                "impact":["The gateway can stop responding."],
                "systems_affected":["Example Gateway 1.0"],
                "solutions":"Install the vendor update.",
                "solution_links":["https://example.test/update"],
                "reference_links":["https://example.test/article"],
                "related_links":["https://example.test/background"],
            }
        });
        let newsletter = normalize(&record, source, &json!({}));
        let hkcert = normalize(&record, "hkcert", &json!({}));
        assert_eq!(template_name(source), template_name("hkcert"));
        assert_eq!(newsletter["field_order"], hkcert["field_order"]);
        assert_eq!(newsletter["template_key"], source);
        assert_eq!(newsletter["digest_category"], "Cybersecurity news");
        assert_eq!(newsletter["article_excerpt"], "Original publisher excerpt.");
        let html = render(source, &newsletter);
        assert!(html.contains(publisher));
        let mut previous = 0;
        for section in [
            "Overview:",
            "<table>",
            "Severity:",
            "Impacts:",
            "Affected system:",
            "CVEs:",
            "Recommendations:",
            "References:",
            "Related Links:",
        ] {
            let index = html.find(section).unwrap();
            assert!(index > previous);
            previous = index;
        }
        for value in [
            "Critical",
            "Example Gateway 1.0",
            "CVE-2026-12345",
            "Install the vendor update.",
        ] {
            assert!(html.contains(value));
        }
        assert_eq!(
            newsletter["references"],
            json!([
                "https://example.test/article",
                "https://example.test/update"
            ])
        );
        assert!(!html.contains("Original article text."));
    }
}

#[test]
fn bleepingcomputer_uses_the_saved_source_field_order() {
    let article = "https://www.bleepingcomputer.com/news/security/example/";
    let record = json!({
        "title":"Example Vendor ships an update",
        "cve_ids":["CVE-2026-12345", "CVE-2026-23456"],
        "source":{"provider":"bleepingcomputer", "detail_url":article},
        "severity":"Critical",
        "details":{
            "summary":"The RSS summary describes the changes.",
            "table":[{"name":"Declared product"}],
            "affected_products":["Invented product"],
        },
    });
    let config = json!({"common":{"subject":"{{title}}", "footer":"Sample footer"},
        "sources":{"bleepingcomputer":{"fields":["title", "collection", "table", "overview", "cves", "references"]}}});
    let newsletter = normalize(&record, "bleepingcomputer", &config);
    assert_eq!(newsletter["template_key"], "bleepingcomputer");
    assert_eq!(newsletter["subject"], record["title"]);
    assert_eq!(newsletter["overview"], record["details"]["summary"]);
    assert_eq!(newsletter["cves"], record["cve_ids"]);
    let html = render("bleepingcomputer", &newsletter);
    assert!(html.contains("BleepingComputer"));
    assert!(html.contains("Sample footer"));
    assert!(html.contains("CVEs:"));
    assert_eq!(
        html.replace("&#x2f;", "/")
            .matches(&format!("href=\"{article}\""))
            .count(),
        1
    );
    assert!(html.find("Declared product").unwrap() < html.find("The RSS summary").unwrap());
    assert!(!html.contains("Invented product"));
    assert!(!html.contains("Critical"));
}

#[test]
fn digest_excerpt_without_a_summary_is_bounded_at_a_unicode_boundary() {
    let content = format!("{} private full-article ending", "é".repeat(300));
    let record = json!({"details":{"content":content}});
    let newsletter = normalize(&record, "the_hacker_news", &json!({}));
    assert_eq!(newsletter["overview"], format!("{}…", "é".repeat(280)));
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
    let html = render("the_hacker_news", &newsletter);
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("Research &amp; findings"));
}
