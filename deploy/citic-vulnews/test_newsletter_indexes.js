const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(__dirname + '/cluster.js', 'utf8');
const members = ['primary', 'standby', 'third'].map((role, i) => ({
    host: `mongo-${role}.citic-vulnews.internal:27217`,
    votes: 1, priority: [2, 1, 0][i],
}));

function migration({healthy = 3} = {}) {
    const existing = new Map([
        ['vulnerabilities.news', [{name: 'observed_desc', key: {observed_at: -1, _id: -1}}]],
    ]);
    const builds = [];
    function run(mode) {
        let plan;
        vm.runInNewContext(script, {
            require: () => ({readFileSync: () => '{"uri":"test-only"}'}),
            process: {env: {
                MONGO_NODE: members[0].host.split(':')[0],
                CITIC_MONGO_ACTION: 'newsletter-indexes',
                CITIC_NEWSLETTER_INDEX_MODE: mode,
            }},
            Mongo: function () {
                this.getDB = db => ({
                    runCommand: command => {
                        if (command.replSetGetConfig) {
                            return {ok: 1, config: {_id: 'citic-vulnews', members}};
                        }
                        if (command.replSetGetStatus) {
                            return {ok: 1, members: members.map((_, i) => ({health: +(i < healthy), state: i ? 2 : 1}))};
                        }
                        if (command.listIndexes) {
                            assert.equal(command.includeBuildUUIDs, true);
                            const indexes = existing.get(`${db}.${command.listIndexes}`);
                            return indexes
                                ? {ok: 1, cursor: {id: 0, firstBatch: indexes}}
                                : {ok: 0, code: 26};
                        }
                        assert.ok(command.createIndexes);
                        builds.push(JSON.parse(JSON.stringify(command)));
                        const namespace = `${db}.${command.createIndexes}`;
                        existing.set(namespace, [...(existing.get(namespace) ?? []), ...command.indexes]);
                        return {ok: 1};
                    },
                });
            },
            print: output => { plan = JSON.parse(output); },
        });
        return plan;
    }
    return {run, existing, builds};
}

test('plans and verifies without writes, then applies only missing indexes', () => {
    const {run, builds, existing} = migration();
    const plan = run();
    assert.deepEqual(plan.flatMap(target => target.indexes.map(index => index.status)),
        ['missing', 'missing', 'missing', 'ready', 'missing']);
    assert.throws(() => run('verify'), /verification failed/);
    assert.equal(builds.length, 0);

    run('apply');
    run('verify');
    run('apply');
    assert.equal(builds.length, 3);
    assert.ok(builds.every(build => build.commitQuorum === 'votingMembers' && build.writeConcern.w === 'majority'));
    assert.deepEqual(Object.keys(builds[0].indexes[1].key),
        ['subscription_id', 'source_collection', 'members.selection_id', 'email', 'sent_at', '_id']);
    assert.equal(existing.get('vulnerabilities.news_scrape_runs')[0].name, 'finished_at_1__id_1');
    assert.equal(existing.get('vulnerabilities.news_scrape_runs')[0].sparse, true);
});

test('rejects a conflicting definition before building an index on any collection', () => {
    const {run, builds, existing} = migration();
    existing.get('vulnerabilities.news').push({
        name: 'newsletter_news_by_scrape', key: {'details.scrape_run_id': 1},
    });
    assert.throws(() => run('apply'), /verification failed/);
    assert.equal(builds.length, 0);
});

test('defers index builds when a voting member is unavailable', () => {
    const {run, builds} = migration({healthy: 2});
    assert.throws(() => run('apply'), /all MongoDB members to be healthy/);
    assert.equal(builds.length, 0);
});

test('an index build in progress cannot pass verification', () => {
    const {run, builds, existing} = migration();
    const spec = run()[0].indexes[0].spec;
    existing.set('web.newsletter_deliveries', [{spec, buildUUID: 'in-progress'}]);
    assert.equal(run()[0].indexes[0].status, 'building');
    assert.throws(() => run('verify'), /verification failed/);
    assert.throws(() => run('apply'), /verification failed/);
    assert.equal(builds.length, 0);
});
