const fs = require('fs');
const env = process.env;
const name = 'citic-vulnews';
const port = 27217;
const members = ['primary', 'standby', 'third'].map(role => `mongo-${role}.${name}.internal:${port}`);
const quorum = {w: 'majority', j: true, wtimeout: 5000};
const action = env.CITIC_MONGO_ACTION;
if (!members.includes(`${env.MONGO_NODE}:${port}`)) throw Error('Incorrect MongoDB node');
const uri = JSON.parse(fs.readFileSync('/run/citic-vulnews/mongo-tools.yml', 'utf8')).uri;
const direct = ['init', 'rotate-certificate'].includes(action);
const connection = new Mongo(direct ? uri.replaceAll(members.join(','), `${env.MONGO_NODE}:${port}`).replace(`replicaSet=${name}`, 'directConnection=true') : uri);
const admin = connection.getDB('admin');

function command(body) {
    const result = admin.runCommand(body);
    if (result.ok !== 1 || result.writeConcernError) throw Error(result.errmsg ?? result.writeConcernError?.errmsg ?? 'MongoDB command failed');
    return result;
}

function checkTopology() {
    const config = command({replSetGetConfig: 1}).config;
    if (config._id !== name || config.members.length !== members.length || !members.every((host, i) =>
        config.members.some(member => member.host === host && member.votes === 1 && member.priority === [2, 1, 0][i] && !member.arbiterOnly))) {
        throw Error('Expected the dedicated three-member CITIC_VULNEWS replica');
    }
}

function newsletterIndexPlan() {
    const receiptKey = field => ({
        subscription_id: 1, source_collection: 1, [field]: 1, email: 1, sent_at: -1, _id: -1,
    });
    const targets = [
        {db: 'web', collection: 'newsletter_deliveries', specs: [
            {name: 'newsletter_receipt_by_selection', key: receiptKey('selection_id')},
            {name: 'newsletter_receipt_by_member', key: receiptKey('members.selection_id')},
        ]},
        {db: 'vulnerabilities', collection: 'news', specs: [
            {name: 'newsletter_news_by_scrape', key: {
                'details.scrape_run_id': 1, 'source.provider': 1, observed_at: 1, _id: 1,
            }, partialFilterExpression: {'details.scrape_run_id': {$exists: true}}},
            {name: 'observed_at_1__id_1', key: {observed_at: 1, _id: 1}},
        ]},
        {db: 'vulnerabilities', collection: 'news_scrape_runs', specs: [
            {name: 'finished_at_1__id_1', key: {finished_at: 1, _id: 1}, sparse: true},
        ]},
    ];

    function matches(index, spec) {
        const sameKey = JSON.stringify(index.key) === JSON.stringify(spec.key);
        const reverseObservation = spec.name === 'observed_at_1__id_1' &&
            JSON.stringify(index.key) === JSON.stringify({observed_at: -1, _id: -1});
        // The crawler requests this name whenever a scrape begins.
        const nameCompatible = spec.name !== 'finished_at_1__id_1' || index.name === spec.name;
        return nameCompatible && (sameKey || reverseObservation) &&
            !index.hidden && !index.unique && index.expireAfterSeconds === undefined &&
            !index.collation && Boolean(index.sparse) === Boolean(spec.sparse) &&
            JSON.stringify(index.partialFilterExpression) === JSON.stringify(spec.partialFilterExpression);
    }

    function listIndexes(db, collection) {
        let result;
        try {
            // A plain index listing can include definitions that are still building.
            result = connection.getDB(db).runCommand({
                listIndexes: collection, includeBuildUUIDs: true, cursor: {batchSize: 100},
            });
        } catch (error) {
            if (error.code !== 26) throw error;
            return [];
        }
        if (result.code === 26) return [];
        if (result.ok !== 1 || result.cursor.id.toString() !== '0') {
            throw Error(`Could not list newsletter indexes on ${db}.${collection}`);
        }
        return result.cursor.firstBatch.map(entry => ({
            ...(entry.spec ?? entry), building: Boolean(entry.buildUUID),
        }));
    }

    return targets.map(({db, collection, specs}) => {
        const existing = listIndexes(db, collection);
        const indexes = specs.map(spec => {
            const named = existing.find(index => index.name === spec.name);
            if (named && !matches(named, spec)) return {spec, status: 'conflict'};
            const matching = existing.filter(index => matches(index, spec));
            const ready = matching.find(index => !index.building);
            if (ready) return {spec, status: 'ready', existingName: ready.name};
            if (matching.length > 0) return {spec, status: 'building'};
            return {spec, status: 'missing'};
        });
        return {db, collection, indexes};
    });
}

function migrateNewsletterIndexes(mode) {
    if (!['plan', 'apply', 'verify'].includes(mode)) throw Error('Unknown newsletter index migration mode');
    checkTopology();
    let plan = newsletterIndexPlan();
    const canBuild = plan.every(target => target.indexes.every(index =>
        index.status === 'ready' || index.status === 'missing'));
    if (mode === 'apply' && canBuild) {
        const status = command({replSetGetStatus: 1});
        if (status.members.filter(member => member.health === 1 && [1, 2].includes(member.state)).length !== members.length) {
            throw Error('Newsletter index builds require all MongoDB members to be healthy');
        }
        for (const {db, collection, indexes} of plan) {
            const missing = indexes.filter(index => index.status === 'missing').map(index => index.spec);
            if (missing.length === 0) continue;
            const result = connection.getDB(db).runCommand({
                createIndexes: collection, indexes: missing, commitQuorum: 'votingMembers', writeConcern: quorum,
            });
            if (result.ok !== 1 || result.writeConcernError) {
                throw Error(`Could not create newsletter indexes on ${db}.${collection}`);
            }
        }
        plan = newsletterIndexPlan();
    }
    print(JSON.stringify(plan));
    const blocked = plan.some(target => target.indexes.some(index =>
        index.status === 'conflict' || (mode !== 'plan' && index.status !== 'ready')));
    if (blocked) throw Error('Newsletter index verification failed');
}

switch (action) {
case 'init': {
    if (`${env.MONGO_NODE}:${port}` !== members[0]) throw Error('Initiate from the production primary');
    const hello = command({hello: 1});
    if (hello.setName && hello.setName !== name) throw Error('Unexpected MongoDB replica set');
    if (!hello.setName) {
        command({replSetInitiate: {_id: name, writeConcernMajorityJournalDefault: true,
            members: members.map((host, _id) => ({_id, host, votes: 1, priority: [2, 1, 0][_id]}))}});
    }
    break;
}
case 'provision': {
    checkTopology();
    command({setDefaultRWConcern: 1, defaultWriteConcern: quorum, writeConcern: quorum});
    const scopes = [
        ['citic_web', 'web-mongo.env', [{role: 'readWrite', db: 'web'}, {role: 'read', db: 'vulnerabilities'}]],
        ['citic_crawler', 'crawler-mongo.env', [{role: 'readWrite', db: 'vulnerabilities'}]],
    ];
    for (const [user, file, roles] of scopes) {
        const app = fs.readFileSync(`/run/citic-vulnews/${file}`, 'utf8').trim().slice('MONGO_URI='.length);
        const prefix = `mongodb://${user}:`;
        if (!app.startsWith(prefix)) throw Error('Incorrect application MongoDB credentials');
        const pwd = decodeURIComponent(app.substring(prefix.length, app.indexOf('@')));
        command({[admin.getUser(user) ? 'updateUser' : 'createUser']: user, pwd, roles, writeConcern: quorum});
    }
    const response = connection.getDB('web').runCommand({update: '__pilot_ha',
        updates: ['readiness', 'quorum'].map(_id => ({q: {_id}, u: {$set: {enabled: true}}, upsert: true})),
        writeConcern: quorum});
    if (response.ok !== 1 || response.writeErrors?.length || response.writeConcernError) throw Error('Could not write readiness markers to a majority');
    break;
}
case 'status': {
    checkTopology();
    const status = command({replSetGetStatus: 1});
    const defaults = command({getDefaultRWConcern: 1});
    print(JSON.stringify({set: status.set, majority: status.writeMajorityCount,
        defaultWriteConcern: defaults.defaultWriteConcern,
        members: status.members.map(({name, health, stateStr, optimeDate}) => ({name, health, state: stateStr, optimeDate}))}));
    if (env.CITIC_REQUIRE_ALL === 'true' && status.members.filter(member => member.health === 1 && [1, 2].includes(member.state)).length !== 3) quit(1);
    break;
}
case 'newsletter-indexes': {
    migrateNewsletterIndexes(env.CITIC_NEWSLETTER_INDEX_MODE ?? 'plan');
    break;
}
case 'rotate-certificate': {
    const hello = command({hello: 1});
    if (hello.setName !== name || hello.me !== `${env.MONGO_NODE}:${port}`) throw Error('Wrong MongoDB endpoint for rotation');
    command({rotateCertificates: 1, message: 'CITIC_VULNEWS strict TLS certificate'});
    break;
}
case 'work-progress': {
    checkTopology();
    const vulnerability = connection.getDB('vulnerabilities');
    const web = connection.getDB('web');
    const crawler = vulnerability.getCollection('__citic_crawler').findOne({_id: 'lease'});
    const mail = web.ha_scheduler.findOne({_id: 'scheduled-mail'});
    const providers = vulnerability.source_catalog.findOne({_id: 'active'})?.providers;
    print(JSON.stringify({news: vulnerability.news.estimatedDocumentCount(),
        catalogProviders: Array.isArray(providers) ? providers.length : null,
        crawlerCheckpointBytes: crawler?.published?.size, crawlerRunningSlot: crawler?.runningSlot,
        crawlerCompletedSlot: crawler?.completedSlot ?? null, schedulerLeaseExpires: mail?.expires ?? null,
        lastSchedulerTick: web.scheduler_health.findOne({_id: 'email_scheduler'})?.last_tick_at ?? null}));
    break;
}
case 'backup-boundary': {
    checkTopology();
    const status = command({replSetGetStatus: 1});
    const databases = command({listDatabases: 1, nameOnly: true}).databases.map(item => item.name);
    const required = ['web', 'vulnerabilities'];
    if (status.myState !== 1 || status.members.filter(member => member.health === 1 && [1, 2].includes(member.state)).length < 2 ||
        !required.every(db => databases.includes(db)) || databases.some(db => !['admin', 'config', 'local', ...required].includes(db))) {
        throw Error('Back up the dedicated CITIC_VULNEWS replica with a writable quorum');
    }
    const leader = `${status.members.find(member => member.self).name}/${status.term}`;
    function timestamp(value) {
        const {t, i} = EJSON.serialize(value).$timestamp;
        return String(BigInt(t) * 4294967296n + BigInt(i));
    }
    print(JSON.stringify({leader, applied: timestamp(status.optimes.appliedOpTime.ts),
        committed: timestamp(status.optimes.lastCommittedOpTime.ts)}));
    break;
}
case 'drill-write': {
    checkTopology();
    const probe = connection.getDB('web').getCollection('__pilot_ha');
    const nonce = new ObjectId();
    const result = probe.insertOne({_id: nonce, kind: 'rehearsal'}, {writeConcern: quorum});
    if (!result.acknowledged) throw Error('Rehearsal write was not acknowledged by a majority');
    if (probe.deleteOne({_id: nonce}, {writeConcern: quorum}).deletedCount !== 1) throw Error('Could not clear the rehearsal marker');
    print('Journaled majority write and cleanup succeeded');
    break;
}
case 'monitor': {
    checkTopology();
    const {username, password} = JSON.parse(fs.readFileSync('/run/citic-monitor.json', 'utf8')).mongo;
    if (username !== 'citic_alerts_monitor' || !/^[a-f0-9]{64}$/.test(password)) throw Error('Invalid monitoring identity');
    const role = 'citic_alerts_reader';
    const privileges = ['maintenance_alert_settings', '__pilot_ha'].map(collection => ({resource: {db: 'web', collection}, actions: ['find']}));
    command({[admin.getRole(role) ? 'updateRole' : 'createRole']: role, privileges, roles: [], writeConcern: quorum});
    command({[admin.getUser(username) ? 'updateUser' : 'createUser']: username, pwd: password,
        roles: [{role, db: 'admin'}], writeConcern: quorum});
    break;
}
case 'alert-recipient': {
    checkTopology();
    const recipient = env.CITIC_ALERT_RECIPIENT;
    if (!/^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$/.test(recipient)) throw Error('Set a single maintenance To address');
    connection.getDB('web').maintenance_alert_settings.updateOne({_id: 'settings'},
        {$set: {enabled: true, to: [recipient]}, $setOnInsert: {cc: [], bcc: []}, $inc: {revision: NumberLong('1')}},
        {upsert: true, writeConcern: quorum});
    break;
}
default: throw Error('Unknown MongoDB action');
}
