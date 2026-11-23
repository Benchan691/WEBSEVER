# The Hacker News integration

Cyberclawer's `the_hacker_news` provider discovers articles through
<https://feeds.feedburner.com/TheHackersNews> and saves full article text to the
existing unified `vulnerabilities.news` collection. It automatically appears in
source selectors after Cyberclawer updates `source_catalog` with `providers = ["all"]`.
No database migration or change to saved subscription settings is needed.

The scraper follows the current news-date window (`--days 1` means today in Hong
Kong), using publication or revision dates from article pages. It does not import
an old archive or use observation time as evidence of a recent story. RSS summaries
are discovery metadata; failed article fetches never replace complete documents.

The source key is `the_hacker_news`; stable IDs have the form
`the_hacker_news:YYYY-MM-permalink-slug`. Full text is in `details.content`, with
optional `summary`, `author`, `categories`, and `reference_links`. Common schema v2
fields contain `title`, `source`, UTC publication/edit/observation timestamps, and
actual `cve_ids` when present. See `tests/fixtures/the_hacker_news.json` for an example.

Reviews support keyword searches, source/date filters, optional CSV narrowing, and
article previews. Articles without CVEs remain eligible for auto-selection using
their stable record ID. Separate news articles mentioning the same CVE remain
distinct. News does not receive an invented severity and remains eligible under
severity thresholds; other review and subscription filters continue to apply.
Subscriptions do not automatically gain an explicit source selection. Existing
dynamic “all sources” selections include new providers as before.

Newsletter previews and reports display the full article, author, topics, dates,
references, and any CVEs. They omit invented severity, CVSS, affected products, and
default vendor remediation. Text remains escaped by the existing template system.
Queues, delivery receipts, and newsletter reset behavior are unchanged.
