// Compare counts and collection definitions without printing or copying account data.
const fs = require('fs');
const crypto = require('crypto');
const source = process.env.CITIC_MANIFEST_SOURCE === 'standalone';
const uri = source ? 'mongodb://127.0.0.1:27017/?directConnection=true' :
    JSON.parse(fs.readFileSync('/run/citic-vulnews/mongo-tools.yml', 'utf8')).uri;
const mongo = new Mongo(uri);
const hello = mongo.getDB('admin').runCommand({hello: 1});
const expectedSet = source ? undefined : 'citic-vulnews';
if (hello.ok !== 1 || hello.setName !== expectedSet || !hello.isWritablePrimary) {
    throw Error('The requested primary MongoDB identity did not match');
}
const critical = new Set(['auth', 'accounts', 'sub_account', 'subscriptions', 'newsletter_deliveries',
    'newsletter_statistics_deliveries', 'report_jobs', 'report_job_inputs', 'news_sync_state', 'source_catalog']);
const collectionOrder = (a, b) => a.name.localeCompare(b.name);
const manifest = {};
for (const name of ['web', 'vulnerabilities']) {
    const database = mongo.getDB(name);
    manifest[name] = database.getCollectionInfos().sort(collectionOrder)
        .filter(info => info.name !== 'system.views' && (source || info.name !== '__pilot_ha'))
        .map(info => {
            const entry = {name: info.name, type: info.type, options: info.options};
            if (info.type !== 'collection') return entry;
            const collection = database.getCollection(info.name);
            entry.indexes = collection.getIndexes().sort(collectionOrder).map(({ns, v, ...spec}) => spec);
            if (critical.has(info.name)) {
                const hash = crypto.createHash('sha256');
                let count = 0;
                for (const row of collection.find().sort({_id: 1})) {
                    hash.update(EJSON.stringify(row, {relaxed: false}));
                    hash.update('\n');
                    count++;
                }
                entry.count = count;
                entry.sha256 = hash.digest('hex');
            } else {
                entry.count = collection.countDocuments({}, {hint: '_id_'});
            }
            return entry;
        });
}
print(EJSON.stringify(manifest, {relaxed: false}));
