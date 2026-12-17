use serde_json::{Value, json};
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

fn key(s: &str) -> String {
    s.to_lowercase()
        .replace('&', " ")
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn vendor_key(s: &str) -> String {
    let k = key(s);
    let mut tokens: Vec<&str> = k.split_whitespace().collect();
    while tokens.len() > 1
        && matches!(
            tokens.last().copied(),
            Some(
                "co" | "company"
                    | "corp"
                    | "corporation"
                    | "gmbh"
                    | "inc"
                    | "incorporated"
                    | "limited"
                    | "llc"
                    | "ltd"
                    | "plc"
            )
        )
    {
        tokens.pop();
    }
    tokens.join(" ")
}

struct Phrase {
    key: String,
    text_needle: String,
    cjk: bool,
}

impl Phrase {
    fn new(key: String) -> Self {
        let cjk = key.chars().any(|c| {
            ('\u{3040}'..='\u{9fff}').contains(&c) || ('\u{ac00}'..='\u{d7af}').contains(&c)
        });
        let text_needle = if cjk {
            key.replace(' ', "")
        } else {
            format!(" {key} ")
        };
        Self {
            key,
            text_needle,
            cjk,
        }
    }

    fn occurs_in(&self, segment: &Segment<'_>) -> bool {
        let text = if self.cjk {
            segment
                .compact
                .get_or_init(|| segment.padded.replace(' ', ""))
        } else {
            &segment.padded
        };
        text.contains(&self.text_needle)
    }
}

fn identity(row: &Value, field: &str, aliases: &str, vendor: bool) -> Vec<Phrase> {
    std::iter::once(&row[field])
        .chain(row[aliases].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .map(|s| if vendor { vendor_key(s) } else { key(s) })
        .filter(|s| !s.is_empty())
        .map(Phrase::new)
        .collect()
}

fn path<'a>(value: &'a Value, keys: &[&str]) -> &'a Value {
    keys.iter().fold(value, |v, k| &v[*k])
}
fn str_value(v: &Value) -> &str {
    v.as_str().unwrap_or("").trim()
}

struct StructuredPair<'a> {
    source: String,
    vendor: &'a str,
    product: &'a str,
    vendor_key: String,
    product_key: String,
}

impl<'a> StructuredPair<'a> {
    fn new(source: String, vendor: &'a str, product: &'a str) -> Self {
        Self {
            source,
            vendor,
            product,
            vendor_key: vendor_key(vendor),
            product_key: key(product),
        }
    }
}

fn structured_pairs(document: &Value) -> Vec<StructuredPair<'_>> {
    let mut out = vec![];
    let pairs: [(&[&str], &[&str], &str); 4] = [
        (&["vendor"], &["product"], "vendor/product"),
        (
            &["details", "vendor"],
            &["details", "product"],
            "details.vendor/product",
        ),
        (
            &["details", "affectedVendor"],
            &["details", "affectedProduct"],
            "details.affectedVendor/affectedProduct",
        ),
        (
            &[
                "details",
                "description",
                "vulnerability_information",
                "vendor",
            ],
            &[
                "details",
                "description",
                "vulnerability_information",
                "product",
            ],
            "details.description.vulnerability_information.vendor/product",
        ),
    ];
    for (vendor, product, source) in pairs {
        let v = str_value(path(document, vendor));
        let p = str_value(path(document, product));
        if !v.is_empty() || !p.is_empty() {
            out.push(StructuredPair::new(source.into(), v, p));
        }
    }
    let arrays: [&[&str]; 8] = [
        &["details", "affected"],
        &["details", "containers", "cna", "affected"],
        &["details", "affected_software"],
        &["details", "affected_products"],
        &["details", "vulnerabilities"],
        &["affected"],
        &["affected_products"],
        &["affected_software"],
    ];
    for names in arrays {
        let value = path(document, names);
        let entries: Vec<&Value> = value
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_else(|| vec![value]);
        for (i, entry) in entries.into_iter().enumerate() {
            if !entry.is_object() {
                continue;
            }
            let vendor = ["vendor", "vendor_name", "manufacturer", "affectedVendor"]
                .iter()
                .find_map(|k| entry[*k].as_str().filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| {
                    ["ecosystem", "vendor", "vendor_name", "manufacturer"]
                        .iter()
                        .find_map(|k| {
                            entry["package"][*k]
                                .as_str()
                                .filter(|s| !s.trim().is_empty())
                        })
                        .unwrap_or("")
                });
            let product = [
                "product",
                "product_name",
                "packageName",
                "affectedProduct",
                "affected",
            ]
            .iter()
            .find_map(|k| entry[*k].as_str().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| {
                ["name", "product", "product_name", "packageName"]
                    .iter()
                    .find_map(|k| {
                        entry["package"][*k]
                            .as_str()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or("")
            });
            if !vendor.is_empty() || !product.is_empty() {
                out.push(StructuredPair::new(
                    format!("{}[{i}]", names.join(".")),
                    vendor,
                    product,
                ));
            }
        }
    }
    out
}

struct Segment<'a> {
    source: String,
    text: &'a str,
    padded: String,
    compact: OnceCell<String>,
}

fn segments(document: &Value) -> Vec<Segment<'_>> {
    const PATHS: &[&[&str]] = &[
        &["affected"],
        &["affected_products"],
        &["affected_software"],
        &["systems_affected"],
        &["affected_systems"],
        &["products"],
        &["product_names"],
        &["title"],
        &["description"],
        &["descriptions"],
        &["summary"],
        &["impacts"],
        &["details", "affected"],
        &["details", "affected_products"],
        &["details", "affected_software"],
        &["details", "systems_affected"],
        &["details", "affected_systems"],
        &["details", "products"],
        &["details", "product_names"],
        &["details", "affectedProduct"],
        &["details", "affectedSystem"],
        &["details", "affectedVendor"],
        &["details", "description"],
        &["details", "descriptions"],
        &["details", "summary"],
        &["details", "source_summary"],
        &["details", "content"],
        &["details", "targeted_technologies"],
        &["details", "containers", "cna", "descriptions"],
    ];
    fn push<'a>(value: &'a Value, source: &str, out: &mut Vec<Segment<'a>>) {
        match value {
            Value::String(s) => {
                let text = s.trim();
                if !text.is_empty() {
                    out.push(Segment {
                        source: source.into(),
                        text,
                        padded: format!(" {} ", key(text)),
                        compact: OnceCell::new(),
                    });
                }
            }
            Value::Array(a) => {
                for v in a {
                    push(v, source, out);
                }
            }
            Value::Object(m) => {
                if let Some(v) = m.get("value") {
                    push(v, source, out);
                }
            }
            _ => (),
        }
    }
    let mut out = vec![];
    for names in PATHS {
        push(path(document, names), &names.join("."), &mut out);
    }
    out
}

fn known(s: &str) -> bool {
    !matches!(
        s,
        "" | "*" | "n a" | "na" | "none" | "not specified" | "unknown" | "unspecified"
    )
}
fn distinctive(s: &str) -> bool {
    let generic = [
        "app",
        "application",
        "client",
        "device",
        "enterprise",
        "library",
        "package",
        "platform",
        "plugin",
        "product",
        "server",
        "service",
        "software",
        "system",
        "tool",
        "web",
    ];
    !generic.contains(&s) && s.chars().filter(|c| !c.is_whitespace()).count() >= 4
}

pub fn validate(filter: &Value) -> Result<(), String> {
    if filter.is_null() {
        return Ok(());
    }
    let Some(m) = filter.as_object() else {
        return Err("Vendor/product filter must be an object.".into());
    };
    for field in m.keys() {
        if ![
            "enabled",
            "schema_version",
            "include_possible_matches",
            "rows",
        ]
        .contains(&field.as_str())
        {
            return Err(format!(
                "Vendor/product filter contains unknown field: {field}"
            ));
        }
    }
    if !filter["enabled"].is_boolean() && !filter["enabled"].is_null() {
        return Err("Vendor/product filter enabled must be true or false.".into());
    }
    if !filter["include_possible_matches"].is_boolean()
        && !filter["include_possible_matches"].is_null()
    {
        return Err("Include possible matches must be true or false.".into());
    }
    if !filter["schema_version"].is_null() && filter["schema_version"] != 1 {
        return Err("Invalid vendor/product schema version.".into());
    }
    let rows = filter["rows"]
        .as_array()
        .ok_or("Vendor/product rows must be a list.")?;
    if rows.len() > 500 {
        return Err("Vendor/product filter must contain at most 500 rows.".into());
    }
    if filter["enabled"] == true && rows.is_empty() {
        return Err("Enabled vendor/product filter requires at least one row.".into());
    }
    let mut total = 0;
    for (i, row) in rows.iter().enumerate() {
        if !row.is_object() {
            return Err(format!("Row {} must be an object.", i + 2));
        }
        if let Some(number) = row.get("row_number") {
            if !number
                .as_u64()
                .is_some_and(|n| (2..=1_048_577).contains(&n))
            {
                return Err(format!("Row {} row_number is invalid.", i + 2));
            }
        }
        for field in ["vendor", "product"] {
            let s = row[field]
                .as_str()
                .ok_or_else(|| format!("Row {} {field} is required.", i + 2))?
                .trim();
            if s.chars().count() > 200 || !known(&key(s)) {
                return Err(format!(
                    "Row {} {field} must contain a usable identity.",
                    i + 2
                ));
            }
            total += s.chars().count();
        }
        for field in ["vendor_aliases", "product_aliases"] {
            let aliases: &[Value] = if let Some(items) = row[field].as_array() {
                items
            } else if row[field].is_null() {
                &[]
            } else {
                return Err(format!("Row {} {field} must be a list.", i + 2));
            };
            if aliases.len() > 10 {
                return Err(format!(
                    "Row {} {field} must contain at most 10 aliases.",
                    i + 2
                ));
            }
            for alias in aliases {
                let s = alias
                    .as_str()
                    .ok_or_else(|| format!("Row {} {field} contains a non-text alias.", i + 2))?;
                if s.chars().count() > 200 || !known(&key(s)) {
                    return Err(format!("Row {} {field} contains an invalid alias.", i + 2));
                }
                total += s.chars().count();
            }
        }
    }
    if total > 100_000 {
        return Err("Vendor/product filter text is too large.".into());
    }
    Ok(())
}

struct InventoryRow<'a> {
    position: usize,
    original: &'a Value,
    number: u64,
    vendors: Vec<Phrase>,
    products: Vec<Phrase>,
}

impl InventoryRow<'_> {
    fn result(&self, confidence: &str, evidence: Value) -> Value {
        json!({
            "confidence": confidence,
            "matched_vendor": self.original["vendor"],
            "matched_product": self.original["product"],
            "row_number": self.number,
            "evidence": evidence,
        })
    }
}

pub(crate) struct PreparedInventory<'a> {
    enabled: bool,
    rows: Vec<InventoryRow<'a>>,
    possible_products: HashSet<String>,
}

impl<'a> PreparedInventory<'a> {
    pub(crate) fn new(filter: &'a Value) -> Self {
        let enabled = filter["enabled"] == true;
        let rows: Vec<_> = filter["rows"]
            .as_array()
            .filter(|_| enabled)
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(i, row)| InventoryRow {
                position: i,
                original: row,
                number: row["row_number"].as_u64().unwrap_or((i + 2) as u64),
                vendors: identity(row, "vendor", "vendor_aliases", true),
                products: identity(row, "product", "product_aliases", false),
            })
            .collect();
        let mut possible_products = HashSet::new();
        if filter["include_possible_matches"] == true {
            let mut owners: HashMap<&str, HashSet<String>> = HashMap::new();
            for row in &rows {
                let owner = vendor_key(str_value(&row.original["vendor"]));
                for product in &row.products {
                    owners
                        .entry(&product.key)
                        .or_default()
                        .insert(owner.clone());
                }
            }
            possible_products.extend(owners.into_iter().filter_map(|(product, vendors)| {
                (vendors.len() == 1 && distinctive(product)).then(|| product.to_owned())
            }));
        }
        Self {
            enabled,
            rows,
            possible_products,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn classify(&self, document: &Value) -> Option<Value> {
        self.classify_with_row(document)
            .map(|(_, evidence)| evidence)
    }

    pub(crate) fn classify_with_row(&self, document: &Value) -> Option<(usize, Value)> {
        if self.rows.is_empty() {
            return None;
        }
        let pairs = structured_pairs(document);
        let complete = pairs
            .iter()
            .any(|pair| known(&pair.vendor_key) && known(&pair.product_key));
        let text = if complete {
            Vec::new()
        } else {
            segments(document)
        };
        for row in &self.rows {
            for pair in &pairs {
                if row
                    .vendors
                    .iter()
                    .any(|vendor| vendor.key == pair.vendor_key)
                    && row
                        .products
                        .iter()
                        .any(|product| product.key == pair.product_key)
                {
                    return Some((row.position, row.result(
                        "confirmed",
                        json!({"type":"structured_pair","source":pair.source,"vendor":pair.vendor,"product":pair.product}),
                    )));
                }
            }
            for segment in &text {
                if row.vendors.iter().any(|vendor| vendor.occurs_in(segment))
                    && row
                        .products
                        .iter()
                        .any(|product| product.occurs_in(segment))
                {
                    return Some((row.position, row.result(
                        "probable",
                        json!({"type":"fallback_segment","source":segment.source,"text":segment.text}),
                    )));
                }
            }
        }
        if self.possible_products.is_empty() || pairs.iter().any(|pair| known(&pair.vendor_key)) {
            return None;
        }
        for row in &self.rows {
            let products = || {
                row.products
                    .iter()
                    .filter(|product| self.possible_products.contains(&product.key))
            };
            for pair in &pairs {
                if products().any(|product| product.key == pair.product_key) {
                    return Some((row.position, row.result(
                        "possible",
                        json!({"type":"structured_product_without_vendor","source":pair.source,"product":pair.product}),
                    )));
                }
            }
            for segment in &text {
                if products().any(|product| product.occurs_in(segment))
                    && !self
                        .rows
                        .iter()
                        .flat_map(|other| &other.vendors)
                        .filter(|vendor| !row.vendors.iter().any(|own| own.key == vendor.key))
                        .any(|vendor| vendor.occurs_in(segment))
                {
                    return Some((row.position, row.result(
                        "possible",
                        json!({"type":"product_without_structured_vendor","source":segment.source,"text":segment.text}),
                    )));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_matching_exposes_the_first_row_position() {
        let filter = json!({"enabled":true,"rows":[
            {"vendor":"Acme","product":"Gateway","row_number":7},
            {"vendor":"Acme","product":"Console","product_aliases":["Console Plus"],"row_number":7},
            {"vendor":"Acme","product":"Console Plus","row_number":8},
        ]});
        let inventory = PreparedInventory::new(&filter);
        let record = json!({"title":"Acme Console Plus update"});
        let (position, evidence) = inventory.classify_with_row(&record).unwrap();
        assert_eq!(position, 1);
        assert_eq!(evidence["row_number"], 7);
        assert_eq!(evidence["matched_product"], "Console");
        assert_eq!(inventory.classify(&record), Some(evidence));
    }

    #[test]
    fn same_structured_entry_is_required() {
        let filter = json!({"enabled":true,"rows":[{"vendor":"Acme","product":"Widget","vendor_aliases":[],"product_aliases":[]}]});
        let inventory = PreparedInventory::new(&filter);
        let crossed = json!({"details":{"affected":[{"vendor":"Acme","product":"Different"},{"vendor":"Other","product":"Widget"}]}});
        assert!(inventory.classify(&crossed).is_none());
        let matched = json!({"details":{"affected":[{"vendor":"Acme, Inc.","product":"Widget"}]}});
        assert_eq!(
            inventory.classify(&matched).unwrap()["confidence"],
            "confirmed"
        );
    }

    #[test]
    fn wiz_article_and_technology_labels_supply_text_evidence() {
        let mut filter = json!({"enabled":true,"include_possible_matches":false,"rows":[{"vendor":"Acme","product":"Cloud Widget"}]});
        let inventory = PreparedInventory::new(&filter);
        for field in ["content", "targeted_technologies"] {
            let document =
                json!({"source":{"provider":"wiz"},"details":{field:["Acme Cloud Widget"]}});
            let matched = inventory.classify(&document).unwrap();
            assert_eq!(matched["confidence"], "probable");
            assert_eq!(matched["evidence"]["source"], format!("details.{field}"));
        }
        let document = json!({"source":{"provider":"wiz"},"details":{"targeted_technologies":["Cloud Widget"]}});
        assert!(inventory.classify(&document).is_none());
        filter["include_possible_matches"] = json!(true);
        assert_eq!(
            PreparedInventory::new(&filter).classify(&document).unwrap()["confidence"],
            "possible"
        );
    }

    #[test]
    fn prepared_inventory_preserves_alias_order_and_structured_evidence() {
        let filter = json!({
            "enabled": true,
            "rows": [
                {"vendor": "Acme", "product": "Gateway", "vendor_aliases": ["Seastar"],
                 "product_aliases": ["Control Panel"], "row_number": 27},
                {"vendor": "Other", "product": "Gateway"},
            ],
        });
        let inventory = PreparedInventory::new(&filter);
        let document = json!({"details":{"affected":[
            {"vendor":"Other","product":"Gateway"},
            {"vendor":"Seastar, Inc.","product":"Control-Panel"},
        ]}});

        assert_eq!(
            inventory.classify(&document),
            Some(json!({
                "confidence":"confirmed", "matched_vendor":"Acme", "matched_product":"Gateway",
                "row_number":27, "evidence":{"type":"structured_pair","source":"details.affected[1]",
                "vendor":"Seastar, Inc.","product":"Control-Panel"},
            }))
        );
    }

    #[test]
    fn prepared_text_matching_preserves_cjk_and_word_boundaries() {
        let filter = json!({"enabled":true,"rows":[
            {"vendor":"Acme","product":"Gateway"},
            {"vendor":"聯 合","product":"網 路閘道"},
        ]});
        let inventory = PreparedInventory::new(&filter);
        assert!(
            inventory
                .classify(&json!({"title":"Macme Gateway"}))
                .is_none()
        );
        assert!(
            inventory
                .classify(&json!({"title":"Acme Gateways"}))
                .is_none()
        );
        assert_eq!(
            inventory.classify(&json!({"title":"   聯合網路閘道更新   "})),
            Some(json!({
                "confidence":"probable", "matched_vendor":"聯 合", "matched_product":"網 路閘道",
                "row_number":3, "evidence":{"type":"fallback_segment","source":"title","text":"聯合網路閘道更新"},
            }))
        );
    }

    #[test]
    fn possible_matches_require_a_unique_owner_and_no_competing_vendor() {
        let filter = json!({"enabled":true,"include_possible_matches":true,"rows":[
            {"vendor":"Acme Inc.","product":"Gateway","product_aliases":["Shared Console"]},
            {"vendor":"Acme","product":"Gateway"},
            {"vendor":"Seastar","vendor_aliases":["Sunfish"],"product":"Shared Console"},
        ]});
        let inventory = PreparedInventory::new(&filter);
        for title in [
            "Shared Console update",
            "Sunfish Gateway issue",
            "GatewayPro update",
        ] {
            assert!(
                inventory.classify(&json!({"title":title})).is_none(),
                "{title}"
            );
        }
        assert_eq!(
            inventory.classify(&json!({"product":"Gateway"})),
            Some(json!({
                "confidence":"possible", "matched_vendor":"Acme Inc.","matched_product":"Gateway",
                "row_number":2, "evidence":{"type":"structured_product_without_vendor",
                "source":"vendor/product","product":"Gateway"},
            }))
        );
    }
}
