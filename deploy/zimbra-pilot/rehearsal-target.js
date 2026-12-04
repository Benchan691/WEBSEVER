// Run with mongosh --nodb. Stage actions require a single-node disposable replica.
const fs = require("node:fs");
const readline = require("node:readline");
const zlib = require("node:zlib");
const legacy = [
    "candidate_vulnerability_items", "filtered_enrichment_results",
    "newsletter_ai_settings", "newsletter_ai_verdicts", "newsletter_filtered",
    "operation_config", "report_metrics", "search_enrichment_results", "search_enrichment_tasks",
];
const pilotHosts = [
    "mongo-primary.testnews.test:27117", "mongo-standby.testnews.test:27117", "mongo-third.testnews.test:27117",
];
const stageModes = ["stage-seed", "stage-audit", "stage-clean", "stage-import"];
const pilotModes = ["pilot-audit", "pilot-import"];
const mode = process.env.TESTNEWS_REHEARSAL;
const webName = "web_zimbra_test";
const newsName = "vulnerabilities_zimbra_test";
const concern = {w: "majority", j: true, wtimeout: 10000};

async function target() {
    if (stageModes.includes(mode)) {
        const local = new Mongo("mongodb://127.0.0.1:27017/?directConnection=true&serverSelectionTimeoutMS=5000");
        const hello = await local.getDB("admin").runCommand({hello: 1});
        if (hello.setName !== "testnews-rehearsal" || !hello.isWritablePrimary
            || !Array.isArray(hello.hosts) || hello.hosts.length !== 1 || hello.hosts[0] !== "localhost:27017") {
            throw Error("Expected the isolated Testnews rehearsal replica");
        }
        return local;
    }
    if (!pilotModes.includes(mode)) throw Error("Choose a Testnews rehearsal action");
    const env = process.env;
    if (!env.MONGO_INITDB_ROOT_USERNAME || !env.MONGO_INITDB_ROOT_PASSWORD) {
        throw Error("Testnews MongoDB credentials are missing");
    }
    const auth = encodeURIComponent(env.MONGO_INITDB_ROOT_USERNAME) + ":" + encodeURIComponent(env.MONGO_INITDB_ROOT_PASSWORD);
    const live = new Mongo("mongodb://" + auth + "@" + pilotHosts.join(",")
        + "/?authSource=admin&replicaSet=testnews&tls=true&tlsCAFile=/run/pilot-mongo/ca.pem"
        + "&readConcernLevel=majority&serverSelectionTimeoutMS=6000");
    const admin = live.getDB("admin");
    const config = (await admin.runCommand({replSetGetConfig: 1})).config;
    const dbs = (await admin.runCommand({listDatabases: 1, nameOnly: true})).databases;
    const expected = ["admin", "config", "local", newsName, webName];
    if (!config || config._id !== "testnews" || !Array.isArray(config.members) || !Array.isArray(dbs)
        || config.members.map(member => member.host).sort().join(",") !== pilotHosts.join(",")
        || dbs.map(item => item.name).sort().join(",") !== expected.join(",")) {
        throw Error("Expected the dedicated three-member Testnews deployment");
    }
    return live;
}

async function inventory(web) {
    if (await web.getName() !== webName) throw Error("Expected the dedicated Testnews web database");
    const names = new Set(await web.getCollectionNames());
    const rows = [];
    for (const name of legacy) {
        if (names.has(name)) rows.push({name, count: await web.getCollection(name).estimatedDocumentCount()});
    }
    return rows;
}

async function seed(web) {
    const items = JSON.parse(fs.readFileSync(process.env.TESTNEWS_CATALOG, "utf8"));
    if (!Array.isArray(items) || items.map(item => item.name).sort().join(",") !== [...legacy].sort().join(",")) {
        throw Error("The catalog must contain exactly the approved legacy names");
    }
    for (const {name, indexes} of items) {
        const collection = web.getCollection(name);
        await collection.updateOne({_id: "synthetic-rehearsal-record"}, {
            $setOnInsert: {run_id: "testnews-rehearsal"},
        }, {upsert: true, writeConcern: concern});
        for (const {key, options} of indexes) await collection.createIndex(key, options);
    }
    print(JSON.stringify(await inventory(web)));
}

async function clean(web) {
    const before = await inventory(web);
    print(JSON.stringify({before}));
    for (const {name} of before) {
        const result = await web.runCommand({drop: name, writeConcern: concern});
        if (!result.ok) throw Error("Unable to remove rehearsal collection " + name);
    }
    const after = await inventory(web);
    if (after.length) throw Error("Rehearsal cleanup was incomplete");
    print(JSON.stringify({after}));
}

function checkAdvisory(record) {
    const match = typeof record._id === "string" && record._id.match(/^(nvd|cve):(?:CVE-)?(\d{4}-\d{4,})$/);
    const fields = ["_id", "schema_version", "code", "title", "observed_at", "published_at",
        "updated_at", "severity", "cve_ids", "details", "source"];
    if (!match || ![match[2], "CVE-" + match[2]].includes(record.code) || record.source?.provider !== match[1]
        || !(record.observed_at instanceof Date) || Object.keys(record).some(field => !fields.includes(field))) {
        throw Error("The rehearsal input is not a public advisory export");
    }
}

async function writeBatch(news, journal, batch) {
    const ids = [...batch.keys()];
    const existing = new Set();
    const cursor = news.find({_id: {$in: ids}}, {_id: 1});
    await cursor.forEach(record => existing.add(record._id));
    const planned = ids.filter(id => !existing.has(id));
    if (!planned.length) return 0;
    // Persist the intended insert IDs before a write that might time out or lose its reply.
    // Stop the pilot crawler writers during a live run so the plan stays accurate.
    fs.writeSync(journal, JSON.stringify({prepared: planned}) + "\n");
    fs.fsyncSync(journal);
    const updates = planned.map(id => ({
        updateOne: {filter: {_id: id}, update: {$setOnInsert: batch.get(id)}, upsert: true},
    }));
    const result = await news.bulkWrite(updates, {ordered: false, writeConcern: concern});
    const inserted = Object.values(result.upsertedIds || {});
    fs.writeSync(journal, JSON.stringify({inserted}) + "\n");
    fs.fsyncSync(journal);
    if (inserted.length !== planned.length || inserted.length !== result.upsertedCount) {
        throw Error("Unexpected concurrent advisory writes; inspect the import journal");
    }
    return inserted.length;
}

async function importNews(news) {
    const archive = fs.createReadStream(process.env.TESTNEWS_NEWS_INPUT);
    const input = archive.pipe(zlib.createGunzip());
    archive.on("error", error => input.destroy(error));
    const lines = readline.createInterface({input, crlfDelay: Infinity});
    const journal = fs.openSync(process.env.TESTNEWS_NEWS_JOURNAL, "ax", 0o600);
    const batch = new Map();
    const limit = mode === "stage-import" ? Number(process.env.TESTNEWS_NEWS_LIMIT || 0) : 0;
    const holdout = process.env.TESTNEWS_NEWS_HOLDOUT;
    let read = 0;
    let inserted = 0;
    let held = 0;
    try {
        for await (const line of lines) {
            if (!line) continue;
            const advisory = EJSON.parse(line);
            checkAdvisory(advisory);
            read++;
            if (advisory._id === holdout) held++;
            else batch.set(advisory._id, advisory);
            if (batch.size >= 350) {
                inserted += await writeBatch(news, journal, batch);
                batch.clear();
            }
            if (limit && read >= limit) break;
        }
        if (batch.size) inserted += await writeBatch(news, journal, batch);
    } finally {
        lines.close();
        input.destroy();
        archive.destroy();
        fs.closeSync(journal);
    }
    if (!read) throw Error("The public advisory export is empty");
    print(JSON.stringify({read, inserted, held, available: await news.estimatedDocumentCount()}));
}

async function run() {
    const connection = await target();
    const web = connection.getDB(webName);
    if (mode === "stage-seed") return seed(web);
    if (mode === "stage-clean") return clean(web);
    if (mode.endsWith("-audit")) {
        const rows = await inventory(web);
        print(JSON.stringify({legacy: rows}));
        if (mode === "pilot-audit" && rows.length) throw Error("Legacy collections are present in the live Testnews database");
        if (mode === "pilot-audit" && process.env.TESTNEWS_NEWS_CANDIDATES) {
            const candidates = JSON.parse(fs.readFileSync(process.env.TESTNEWS_NEWS_CANDIDATES, "utf8"));
            if (!Array.isArray(candidates) || candidates.length > 200
                || candidates.some(id => typeof id !== "string" || !/^nvd:CVE-\d{4}-\d{4,}$/.test(id))) {
                throw Error("Invalid rehearsal advisory candidates");
            }
            const existing = new Set();
            const news = connection.getDB(newsName).news;
            await news.find({_id: {$in: candidates}}, {_id: 1}).forEach(item => existing.add(item._id));
            print(JSON.stringify({holdout: candidates.find(id => !existing.has(id)) || null}));
        }
        return;
    }
    if ((await inventory(web)).length) throw Error("Clear the rehearsal legacy collections before importing");
    return importNews(connection.getDB(newsName).news);
}

run();
