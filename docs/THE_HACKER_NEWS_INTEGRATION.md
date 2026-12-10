# Cybersecurity news integration

Cyberclawer's `the_hacker_news` provider discovers articles through
<https://feeds.feedburner.com/TheHackersNews> and saves full article text to the
existing unified `vulnerabilities.news` collection. The `bleepingcomputer` provider
stores plain-text summaries and metadata from its main RSS feed in the same
collection. Both appear in source selectors after Cyberclawer updates
`source_catalog` with `providers = ["all"]`.
No database migration or change to saved subscription settings is needed.

Both scrapers use source dates for the Hong Kong calendar window (`--days 1` means
today). The Hacker News checks article publication and revision dates. BleepingComputer
uses RSS publication times.

The source key is `the_hacker_news`; stable IDs have the form
`the_hacker_news:YYYY-MM-permalink-slug`. Full text is in `details.content`, with
optional `source_summary`, `author`, `categories`, and `reference_links`. Common schema v2
fields contain `title`, `source`, UTC publication/edit/observation timestamps, and
actual `cve_ids` when present. See `tests/fixtures/the_hacker_news.json` for an example.
BleepingComputer uses `bleepingcomputer:<category>/<slug>`, with its RSS excerpt in
`details.source_summary` and optional `details.author`, `details.categories`, and `cve_ids`.
Older records store the publisher excerpt in `details.summary`.

Reviews support keyword searches, source/date filters, optional CSV narrowing, and
article previews. Articles without CVEs remain eligible for auto-selection using
their stable record ID. Separate news articles mentioning the same CVE remain
distinct. Cyberclawer assigns `Critical` to newly normalized articles from these
two sources. The portal still treats both publishers as cybersecurity news for
review and subscription filtering.
Subscriptions do not automatically gain an explicit source selection. Existing
dynamic “all sources” selections include new providers as before.

Reviews, subscriptions, and the template editor group sources under **Security
advisories** and **Cybersecurity news**. CSV filtering for publisher news uses the
headline, summary, and body when present. A match follows the existing inventory
rules for vendors, products, and aliases. Wiz retains its all-incidents delivery rule.

The two publishers use the HKCERT email layout. It shows the actual publisher,
normalized overview, severity, impacts, affected systems, CVEs, recommendations,
and links where available. Older articles can use their publisher excerpt and
original article link in the same layout.
