// Control and checkpoint records are shared by the Testnews replica set.
const fs = require('fs');
const crypto = require('crypto');
const env = process.env;
const token = env.PILOT_CRAWLER_TOKEN;
const action = env.PILOT_CRAWLER_ACTION;
const wc = {w: 'majority', j: true, wtimeout: 5000};
const production = env.CITIC_CRAWLER_PROFILE === 'production';
if (!/^[a-f0-9]{32}$/.test(token)) throw Error('Invalid task token');
function connectionURI() {
    if (production) {
        const line = fs.readFileSync('/run/citic-vulnews/crawler-mongo.env', 'utf8').trim();
        if (!line.startsWith('MONGO_URI=mongodb://citic_crawler:') || !line.includes('replicaSet=citic-vulnews&')) {
            throw Error('Expected the dedicated production crawler identity');
        }
        return line.slice('MONGO_URI='.length) + '&socketTimeoutMS=7000';
    }
    if (!env.PILOT_MONGO_APP_USERNAME || !env.PILOT_MONGO_APP_PASSWORD) throw Error('Missing crawler database credentials');
    const auth = `${encodeURIComponent(env.PILOT_MONGO_APP_USERNAME)}:${encodeURIComponent(env.PILOT_MONGO_APP_PASSWORD)}`;
    return `mongodb://${auth}@${env.PILOT_MONGO_SEEDS}/?authSource=admin&replicaSet=testnews&tls=true&tlsCAFile=/run/pilot-mongo/ca.pem&w=majority&journal=true&wtimeoutMS=5000&serverSelectionTimeoutMS=4000&socketTimeoutMS=7000`;
}
const conn = new Mongo(connectionURI());
const db = conn.getDB(production ? 'vulnerabilities' : 'vulnerabilities_zimbra_test');
const prefix = production ? '__citic_crawler' : '__testnews_crawler';
const leases = db.getCollection(prefix);
const chunks = db.getCollection(`${prefix}_chunks`);
const maxSize = 536870912;
const chunkSize = 1048576;
const file = '/run/pilot-checkpoint/crawler.tar.gz';

const initial = { _id: 'lease' };
const active = { ...initial, owner: token, $expr: { $gt: ['$expires', '$$NOW'] } };
const renewal = [{ $set: { owner: token, expires: { $add: ['$$NOW', 90000] } } }];
const slot = {$dateTrunc: {date: '$$NOW', unit: 'hour', timezone: 'Asia/Hong_Kong'}};

function hasLease() {
    const result = db.runCommand({find: prefix, filter: active, limit: 1,
        singleBatch: true, readConcern: {level: 'linearizable'}, maxTimeMS: 4000});
    if (result.ok !== 1 || result.cursor.firstBatch.length !== 1) quit(75);
    return result.cursor.firstBatch[0];
}

switch (action) {
case 'acquire': {
    try {
        leases.updateOne(initial, { $setOnInsert: { expires: new Date(0) } }, { upsert: true, writeConcern: wc });
    } catch (error) {
        if (error.code !== 11000) throw error;
    }
    const expired = { $lte: ['$expires', '$$NOW'] };
    const eligible = production ? {$and: [expired, {$ne: [{$ifNull: ['$completedSlot', new Date(0)]}, slot]}]} : expired;
    const acquire = production ? [{ $set: { ...renewal[0].$set, runningSlot: slot } }] : renewal;
    const result = leases.updateOne({ ...initial, $expr: eligible }, acquire, { writeConcern: wc });
    if (result.matchedCount !== 1) quit(75);
    break;
}
case 'renew':
    if (leases.updateOne(active, renewal, { writeConcern: wc }).matchedCount !== 1) quit(75);
    break;
case 'release':
    leases.updateOne({ ...initial, owner: token }, { $set: { expires: new Date(0) } }, { writeConcern: wc });
    break;
case 'cache-list': {
    if (!production) throw Error('The cache list is for the production crawler');
    const references = new Set();
    for (const row of db.news_sync_state.find({$or: [{'tasks.cache': {$type: 'string'}},
        {'tasks.child_cache': {$type: 'string'}}, {cache: {$type: 'string'}}]}, {provider: 1, tasks: 1, cache: 1})) {
        if (!/^[a-zA-Z0-9_-]+$/.test(row.provider)) continue;
        for (const item of [row, ...(row.tasks ?? [])]) {
            for (const checksum of [item.cache, item.child_cache]) {
                if (/^[a-f0-9]{64}$/.test(checksum)) references.add(`sync-cache/${row.provider}/${checksum}.json`);
            }
        }
    }
    fs.writeFileSync('/run/pilot-checkpoint/cache-list.txt', `${[...references].sort().join('\n')}\n`);
    break;
}
case 'restore': {
    const checkpoint = hasLease().published;
    if (!checkpoint) break;
    if (!/^[a-f0-9]{32}$/.test(checkpoint.id) || !/^[a-f0-9]{64}$/.test(checkpoint.sha256) ||
        !Number.isSafeInteger(checkpoint.size) || checkpoint.size < 1 || checkpoint.size > maxSize) {
        throw Error('Invalid shared crawler checkpoint');
    }
    const hash = crypto.createHash('sha256');
    let count = 0;
    const fd = fs.openSync(file, 'wx', 0o600);
    try {
        for (let i = 0; i < Math.ceil(checkpoint.size / chunkSize); i++) {
            const part = chunks.findOne({ _id: `${checkpoint.id}:${i}` });
            if (!part || typeof part.contents?.value !== 'function') throw Error('Missing shared crawler checkpoint chunk');
            const data = Buffer.from(part.contents.value());
            if (data.length !== Math.min(chunkSize, checkpoint.size - count)) throw Error('Invalid checkpoint chunk length');
            hash.update(data);
            if (fs.writeSync(fd, data) !== data.length) throw Error('Short checkpoint write');
            count += data.length;
        }
    } finally { fs.closeSync(fd); }
    if (count !== checkpoint.size || hash.digest('hex') !== checkpoint.sha256) {
        throw Error('Shared crawler checkpoint checksum mismatch');
    }
    break;
}
case 'save': {
    const lease = hasLease();
    const previous = lease.published;
    const size = fs.statSync(file).size;
    if (size < 1 || size > maxSize) throw Error('Crawler checkpoint exceeds the supported size');
    const hash = crypto.createHash('sha256');
    const fd = fs.openSync(file, 'r');
    const buffer = Buffer.alloc(chunkSize);
    try {
        for (let i = 0, count = 0; count < size; i++) {
            if (i % 8 === 0 && leases.updateOne(active, renewal, { writeConcern: wc }).matchedCount !== 1) quit(75);
            const len = fs.readSync(fd, buffer, 0, Math.min(buffer.length, size - count), null);
            if (!len) throw Error('Short checkpoint read');
            const data = buffer.subarray(0, len);
            hash.update(data);
            chunks.replaceOne({ _id: `${token}:${i}` }, { _id: `${token}:${i}`,
                checkpoint: token, contents: new Binary(Buffer.from(data)) }, { upsert: true, writeConcern: wc });
            count += len;
        }
    } finally { fs.closeSync(fd); }
    const fields = { published: {id: token, size, sha256: hash.digest('hex')} };
    if (production && env.CITIC_CRAWLER_SEED !== '1') fields.completedSlot = lease.runningSlot;
    const result = leases.updateOne(active, { $set: fields }, { writeConcern: wc });
    if (result.matchedCount !== 1) quit(75);
    // Remove only the snapshot this writer replaced, never a newer writer's data.
    if (previous && previous.id !== token) chunks.deleteMany({ checkpoint: previous.id }, { writeConcern: wc });
    break;
}
default: throw Error('Unknown crawler coordination action');
}
