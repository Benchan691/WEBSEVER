pub(crate) const NEWS_PROVIDERS: [&str; 3] = ["wiz", "the_hacker_news", "bleepingcomputer"];

pub(crate) fn is_news(source: &str) -> bool {
    NEWS_PROVIDERS.contains(&source)
}

pub(crate) fn category(source: &str) -> &'static str {
    if is_news(source) { "news" } else { "advisory" }
}

pub(crate) fn display_name(source: &str) -> &str {
    match source {
        "bleepingcomputer" => "BleepingComputer",
        "the_hacker_news" => "The Hacker News",
        "wiz" => "Wiz Cloud Threat Landscape",
        _ => source,
    }
}
