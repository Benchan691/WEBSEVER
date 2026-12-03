const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const code = fs.readFileSync(__dirname + "/mongo-control.js", "utf8");
const names = ["primary.testnews.lan", "standby.testnews.lan", "third.testnews.lan"];
const addresses = names.map(name => name + ":27117");
const timestamp = value => ({ compare: other => value - other.value, value });
const replica = (count, thirdVotes = 1) => ({
    _id: "testnews", version: 7,
    members: addresses.slice(0, count).map((host, index) => ({
        _id:index, host, priority:index > 0 ? 0 : 1, votes:index === 2 ? thirdVotes : 1
    }))
});

function run(action, cfg, { committed = true, local = 0, primary = local, synced = true,
                   durable = true, healthy = [true, true, true], confirmed = true } = {}) {
    const requests = [];
    const output = [];
    const runCommand = request => {
        requests.push(request);
        if (request.hello) return {ok:1, isWritablePrimary:local === primary};
        if (request.replSetGetConfig) return {ok:1, config:structuredClone(cfg), commitmentStatus:committed};
        if (request.replSetGetStatus) return {
            ok:1, myState:1, optimes:{lastCommittedOpTime:{ts:timestamp(8)}},
            members:cfg.members.map(({host, _id}) => ({
                name:host, self:_id === primary, state:_id === primary ? 1 : (_id === 2 && !synced ? 5 : 2),
                health:healthy[_id] ? 1 : 0,
                optime:{ts:timestamp(8)}, optimeDurable:{ts:timestamp(_id === 2 && !durable ? 7 : 8)}
            }))
        };
        if (request.replSetReconfig || request.update) return {ok:1};
        if (request.find && confirmed) return {ok:1, cursor:{firstBatch:[{enabled:true}]}};
        if (request.find) return {ok:0, errmsg:"Majority not available"};
        throw new Error("Unexpected command: " + JSON.stringify(request));
    };
    let connection;
    let exit = 0;
    const stopped = {code:0};
    try {
        vm.runInNewContext(code, {
            process:{env:{
                MONGO_INITDB_ROOT_USERNAME:"root", MONGO_INITDB_ROOT_PASSWORD:"test-only",
                PILOT_MONGO_MEMBER:names[local], PILOT_MONGO_PEER:names[local === 0 ? 1 : 0],
                PILOT_MONGO_THIRD:names[2], PILOT_MONGO_ACTION:action
            }},
            Mongo:function(uri) {
                connection = uri;
                this.getDB = () => ({runCommand});
                this.startSession = options => {
                    assert.equal(options.causalConsistency, false);
                    return {getDatabase:() => ({runCommand}), endSession:() => {}};
                };
            },
            EJSON:JSON,
            print:line => output.push(JSON.parse(line)),
            quit:code => { stopped.code = code; throw stopped; }
        });
    } catch (error) {
        if (error !== stopped) throw error;
        exit = error.code;
    }
    const changes = requests.filter(request => request.replSetReconfig);
    return {exit, requests, output, changes, connection};
}

test("adds a third data replica as a nonvoter, with both app hosts eligible", () => {
    const result = run("add-voter", replica(2));
    assert.equal(result.exit, 75);
    assert.equal(result.changes.length, 1);
    const [{replSetReconfig, force}] = result.changes;
    assert.equal(force, undefined);
    assert.equal(replSetReconfig.version, 8);
    assert.equal(replSetReconfig.members[1].priority, 1);
    assert.equal(replSetReconfig.members[2].priority, 0);
    assert.equal(replSetReconfig.members[2].votes, 0);
});

test("does not enable the new vote until initial sync and journal catch-up complete", () => {
    const cfg = replica(3, 0);
    cfg.members[1].priority = 1;
    for (const state of [{synced:false}, {durable:false}, {committed:false}]) {
        const result = run("add-voter", cfg, state);
        assert.equal(result.exit, 75);
        assert.equal(result.changes.length, 0);
    }
    const result = run("add-voter", cfg);
    assert.equal(result.exit, 0);
    assert.equal(result.changes.length, 1);
    assert.equal(result.changes[0].replSetReconfig.members[2].votes, 1);
    assert.equal(result.changes[0].force, undefined);
});

test("only rolls back when the two original data voters are available", () => {
    const cfg = replica(3);
    cfg.members[1].priority = 1;
    assert.equal(run("remove-voter", cfg, {healthy:[true, false, true]}).changes.length, 0);
    const result = run("remove-voter", cfg);
    assert.equal(result.changes.length, 1);
    assert.equal(result.changes[0].replSetReconfig.members.length, 2);
    assert.equal(result.changes[0].force, undefined);
});

test("quorum proves a primary reachable from the other app host and rejects loss of majority", () => {
    const cfg = replica(3);
    cfg.members[1].priority = 1;
    const result = run("quorum", cfg, {local:0, primary:1, healthy:[false, true, true]});
    assert.equal(result.output[0].writable, true);
    assert.equal(result.output[0].local_primary, false);
    assert.equal(result.output[0].healthy_members, 2);
    assert.match(result.connection, /replicaSet=testnews/);
    assert.doesNotMatch(result.connection, /directConnection/);
    assert.equal(result.requests.find(request => request.find).readConcern.level, "linearizable");
    assert.equal(run("quorum", cfg, {confirmed:false}).exit, 75);
    assert.throws(() => run("quorum", replica(2)), /three voting data members/);
});
