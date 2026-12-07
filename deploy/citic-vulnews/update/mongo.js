const fs = require('fs');
const local = process.env.MONGO_NODE;
const peers = ['primary', 'standby', 'third'].map(role => 'mongo-' + role + '.citic-vulnews.internal:27217');
if (!peers.includes(local + ':27217')) throw Error('Wrong deployment');
const uri = JSON.parse(fs.readFileSync('/run/citic-vulnews/mongo-tools.yml', 'utf8')).uri;
const action = process.env.CITIC_UPDATE_ACTION;
const direct = uri.replace(peers.join(','), local + ':27217').replace('replicaSet=citic-vulnews', 'directConnection=true');
const admin = new Mongo(action === 'cluster-status' ? uri : direct).getDB('admin');
const hello = admin.runCommand({hello: 1});
if (hello.setName !== 'citic-vulnews' || (action !== 'cluster-status' && hello.me !== local + ':27217')) throw Error('Wrong replica member');

function command(db, query) {
    const reply = db.runCommand(query);
    if (reply.ok !== 1 || reply.writeConcernError || reply.writeErrors?.length) throw Error('MongoDB command failed');
    return reply;
}

const quorum = {w: 'majority', j: true, wtimeout: 5000};
if (action === 'status' || action === 'cluster-status') {
    const s = command(admin, {replSetGetStatus: 1});
    const rw = command(admin, {getDefaultRWConcern: 1});
    const config = command(admin, {replSetGetConfig: 1}).config;
    if (config.members.length !== 3 || !peers.every((name, i) => config.members.some(
        member => member.host === name && member.votes === 1 && member.priority === [2, 1, 0][i] && !member.arbiterOnly
    ))) throw Error('Unexpected production voters');
    const fcv = command(admin, {getParameter: 1, featureCompatibilityVersion: 1}).featureCompatibilityVersion;
    const version = command(admin, {buildInfo: 1}).version;
    print(JSON.stringify({
        role: s.members.find(m => m.name === local + ':27217').stateStr, version,
        fcv: fcv.version, changingFCV: Boolean(fcv.targetVersion), majority: s.writeMajorityCount,
        journaling: config.writeConcernMajorityJournalDefault === true,
        defaultConcern: rw.defaultWriteConcern,
        members: s.members.map(m => ({
            name: m.name, state: m.stateStr, health: m.health,
            optime: m.optimeDate,
        })),
    }));
} else if (action === 'step-down') {
    if (!hello.isWritablePrimary) throw Error('Requested node is no longer the primary');
    command(admin, {replSetStepDown: 120, secondaryCatchUpPeriodSecs: 20});
    print('{}');
} else {
    const connection = new Mongo(uri);
    const web = connection.getDB('web');
    const vuln = connection.getDB('vulnerabilities');
    if (action === 'jobs') {
        const crawlerLeases = vuln.getCollection('__citic_crawler');
        const crawler = crawlerLeases.findOne({_id: 'lease'});
        const activeCrawler = crawlerLeases.findOne({
            _id: 'lease', $expr: {$gt: ['$expires', '$$NOW']},
        });
        const attempts = web.ha_mail_attempts.findOne({
            state: 'attempting', $expr: {$gt: ['$started_at', {$subtract: ['$$NOW', 90000]}]},
        });
        print(JSON.stringify({
            crawlerActive: Boolean(activeCrawler),
            checkpoint: crawler?.published?.sha256 ?? null,
            crawlerSlot: crawler?.completedSlot ?? null,
            mailInFlight: Boolean(attempts),
            schedulerTick: web.scheduler_health.findOne({_id: 'email_scheduler'})?.last_tick_at ?? null,
        }));
    } else if (action === 'write') {
        const id = new ObjectId();
        command(web, {insert: '__pilot_ha', documents: [{_id: id, kind: 'update-check'}], writeConcern: quorum});
        command(web, {delete: '__pilot_ha', deletes: [{q: {_id: id}, limit: 1}], writeConcern: quorum});
        print('{}');
    } else {
        throw Error('Unknown update probe');
    }
}
