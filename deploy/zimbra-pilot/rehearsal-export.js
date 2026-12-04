// Run with mongosh --nodb on the production host. Outputs public news or index metadata.
const legacy = [
    "candidate_vulnerability_items", "filtered_enrichment_results",
    "newsletter_ai_settings", "newsletter_ai_verdicts", "newsletter_filtered",
    "operation_config", "report_metrics", "search_enrichment_results", "search_enrichment_tasks",
];
const mode = process.env.TESTNEWS_EXPORT;
if (!["catalog", "news"].includes(mode)) throw Error("Choose TESTNEWS_EXPORT=catalog or news");
const source = new Mongo("mongodb://127.0.0.1:27017/?directConnection=true&serverSelectionTimeoutMS=5000");
const hello = source.getDB("admin").runCommand({hello: 1});
if (!hello.ok || !hello.isWritablePrimary || hello.setName || hello.msg) {
    throw Error("Expected the standalone local source");
}

function catalog() {
    const web = source.getDB("web");
    const entries = web.getCollectionInfos({name: {$in: legacy}}, true);
    if (entries.length !== legacy.length || entries.some(entry => entry.type !== "collection")) {
        throw Error("The expected legacy collection catalog has changed");
    }
    return legacy.map(name => ({
        name,
        indexes: web.getCollection(name).getIndexes().filter(index => index.name !== "_id_")
            .map(index => {
                const options = {name: index.name, unique: index.unique === true};
                if (index.expireAfterSeconds !== undefined) options.expireAfterSeconds = Number(index.expireAfterSeconds);
                return {key: index.key, options};
            }),
    }));
}

function text(value, limit) {
    if (typeof value !== "string") return "";
    return value.replace(/\x60{3}[\s\S]*?\x60{3}/g, " ")
        .replace(/<\/?[a-z][^>]{0,500}>/gi, " ")
        .replace(/\bhttps?:\/\/[^\s<>"']+/gi, "[link]")
        .replace(/[\w.%+-]+@[\w.-]+\.[a-z]{2,}/gi, "[email]")
        .replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, limit);
}

function publicSource(value, provider, code) {
    try {
        const url = new URL(value);
        if (url.protocol !== "https:" || url.username || url.password || url.port) return false;
        if (provider === "nvd") {
            return url.hostname === "nvd.nist.gov"
                && ["/VULN/DETAIL", "/VULN/DETAIL/" + code].includes(url.pathname.toUpperCase());
        }
        if (["github.com", "raw.githubusercontent.com"].includes(url.hostname)) {
            return /^\/cveproject\/cvelistv5\//i.test(url.pathname)
                && url.pathname.toUpperCase().endsWith("/" + code + ".JSON");
        }
        if (["www.cve.org", "cve.org", "cve.mitre.org"].includes(url.hostname)) {
            return (url.searchParams.get("id") || url.searchParams.get("name") || "").toUpperCase() === code
                || url.pathname.toUpperCase().endsWith("/" + code);
        }
    } catch (_) {
        return false;
    }
    return false;
}

function date(value) {
    if (!value) return null;
    const result = new Date(value);
    return Number.isNaN(result.getTime()) ? null : result;
}

function affected(value) {
    if (!Array.isArray(value)) return [];
    return value.slice(0, 20).map(entry => {
        const result = {vendor: text(entry?.vendor, 180), product: text(entry?.product, 180)};
        if (Array.isArray(entry?.versions)) {
            result.versions = entry.versions.slice(0, 12).map(version => ({
                version: text(version?.version, 100),
                status: text(version?.status, 25),
                lessThan: text(version?.lessThan, 100),
                lessThanOrEqual: text(version?.lessThanOrEqual, 100),
            }));
        }
        return result;
    }).filter(entry => entry.vendor || entry.product);
}

function advisory(record) {
    const match = typeof record._id === "string" && record._id.match(/^(nvd|cve):(?:CVE-)?(\d{4}-\d{4,})$/);
    if (!match || record.source?.provider !== match[1]) return null;
    const [, provider, number] = match;
    const code = "CVE-" + number;
    const urls = [record.source?.url, record.source?.detail_url, record.details?.detail_url];
    if (!urls.some(url => publicSource(url, provider, code))) return null;
    const observed = date(record.observed_at);
    if (!observed) return null;

    const publicUrl = provider === "nvd"
        ? "https://nvd.nist.gov/vuln/detail/" + code
        : "https://www.cve.org/CVERecord?id=" + code;
    const descriptions = Array.isArray(record.details?.descriptions) ? record.details.descriptions : [];
    const description = text(record.details?.description || descriptions.find(value => value?.lang === "en")?.value, 2400);
    const details = {description};
    if (provider === "cve") details.descriptions = description ? [{lang: "en", value: description}] : [];
    const products = affected(record.details?.affected);
    if (products.length) details.affected = products;
    const score = Number(record.details?.base_score);
    if (record.details?.base_score != null && Number.isFinite(score) && score >= 0 && score <= 10) {
        details.base_score = score;
    }
    const vector = record.details?.cvss_vector;
    if (typeof vector === "string" && /^[A-Z0-9:./_()-]{1,160}$/.test(vector)) details.cvss_vector = vector;

    const result = {
        _id: record._id, schema_version: 2, code: record.code === number ? number : code,
        title: text(record.title, 300) || code,
        observed_at: observed, cve_ids: [code], details,
        source: {provider, url: publicUrl, detail_url: publicUrl},
    };
    for (const field of ["published_at", "updated_at"]) {
        const value = date(record[field]);
        if (value) result[field] = value;
    }
    if (typeof record.severity === "string" && /^(critical|high|medium|moderate|low|none|unknown)$/i.test(record.severity)) {
        result.severity = record.severity;
    }
    return result;
}

if (mode === "catalog") {
    print(JSON.stringify(catalog()));
} else {
    source.getDB("vulnerabilities").news.find({"source.provider": {$in: ["nvd", "cve"]}}, {
        _id: 1, code: 1, title: 1, observed_at: 1, published_at: 1, updated_at: 1, severity: 1,
        source: 1, "details.detail_url": 1, "details.description": 1, "details.descriptions": 1,
        "details.affected": 1, "details.base_score": 1, "details.cvss_vector": 1,
    }).batchSize(350).forEach(record => {
        const result = advisory(record);
        if (result) print(EJSON.stringify(result));
    });
}
