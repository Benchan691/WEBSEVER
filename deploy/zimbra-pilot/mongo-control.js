const env = process.env;
const host = env.PILOT_MONGO_MEMBER + ":27117";
const peerName = env.PILOT_MONGO_PEER + ":27117";
const thirdName = env.PILOT_MONGO_THIRD ? env.PILOT_MONGO_THIRD + ":27117" : null;
const replicaNames = thirdName ? [host, peerName, thirdName] : [host, peerName];
const dbNames = ["web_zimbra_test", "vulnerabilities_zimbra_test"];
const username = encodeURIComponent(env.MONGO_INITDB_ROOT_USERNAME);
const password = encodeURIComponent(env.MONGO_INITDB_ROOT_PASSWORD);
const clusterProbe = env.PILOT_MONGO_ACTION === "quorum";
const mongo = new Mongo(
    "mongodb://" + username + ":" + password + "@" + (clusterProbe ? replicaNames.join(",") : host) +
    "/?authSource=admin&tls=true&tlsCAFile=/run/pilot-mongo/ca.pem" +
    "&serverSelectionTimeoutMS=3000&connectTimeoutMS=2500&socketTimeoutMS=8000" +
    (clusterProbe ? "&replicaSet=testnews&readPreference=primary" :
        "&directConnection=true&readPreference=secondaryPreferred&readConcernLevel=local")
);
const admin = mongo.getDB("admin");

function command(body) {
    const result = admin.runCommand(body);
    if (result.ok !== 1 || result.writeConcernError) {
        throw Error(result.errmsg ?? result.writeConcernError?.errmsg ?? "MongoDB command failed");
    }
    return result;
}

function pilotMembers(configuration, expected) {
    const members = configuration.members;
    return configuration._id === "testnews" && members.length === expected.length &&
        expected.every(name => members.some(member => member.host === name && !member.arbiterOnly));
}

function healthyMember(member) {
    return !!member && member.health === 1 && [1, 2].includes(member.state);
}

function threeVoters(configuration) {
    return !!thirdName && pilotMembers(configuration, replicaNames) &&
        configuration.members.every(member => member.votes === 1 && !member.newlyAdded) &&
        configuration.members.filter(member => member.priority > 0).length === 2;
}

function status() {
    const result = command({replSetGetStatus:1});
    const configuration = command({replSetGetConfig:1}).config;
    const voting = configuration.members.filter(member => member.votes === 1);
    const peer = result.members.find(member => member.name === peerName);
    const local = result.members.find(member => member.self);
    if (!local || configuration._id !== "testnews") throw Error("Unknown pilot MongoDB configuration.");
    const lagSeconds = peer ? Math.max(0, (local.optimeDate - peer.optimeDate) / 1000) : null;
    const pair = configuration.members.length === 2 && voting.length === 2 && !!peer;
    const allReady = pair && healthyMember(peer);
    const applied = result.optimes.appliedOpTime;
    const durable = result.optimes.durableOpTime;
    const hasData = result.myState === 2 && pair && !!applied?.ts && !!durable?.ts;
    return {
        state: result.myState,
        localPrimary: result.myState === 1,
        single: configuration.members.length === 1 && voting.length === 1,
        pair,
        allReady,
        threeReady: threeVoters(configuration) &&
            replicaNames.every(name => healthyMember(result.members.find(member => member.name === name))),
        writablePair: result.myState === 1 && allReady,
        peerPrimary: allReady && peer.state === 1,
        recoverable: hasData,
        lag_seconds: allReady ? lagSeconds : null,
        applied: applied ? EJSON.stringify(applied) : null,
        durable: durable ? EJSON.stringify(durable) : null
    };
}

function reconfigure(cfg) {
    cfg.version++;
    command({replSetReconfig:cfg, maxTimeMS:7000});
}

function changeThirdMember(remove) {
    if (!thirdName || !command({hello:1}).isWritablePrimary) {
        throw Error("Run this command on the pilot's current MongoDB primary.");
    }
    const {config:cfg, commitmentStatus} = command({replSetGetConfig:1, commitmentStatus:true});
    const expected = cfg.members.some(member => member.host === thirdName) ? replicaNames : [host, peerName];
    if (!pilotMembers(cfg, expected) ||
            cfg.members.filter(member => member.host !== thirdName).some(member => member.votes !== 1)) {
        throw Error("Expected the known Testnews replica members and two existing data voters.");
    }
    const result = command({replSetGetStatus:1});
    const peer = result.members.find(member => member.name === peerName);
    if (!commitmentStatus || !healthyMember(peer)) return false;
    const third = cfg.members.find(member => member.host === thirdName);
    if (remove) {
        if (!third) return true;
        if (third.priority !== 0 || cfg.members.some(member => member.host !== thirdName && member.priority <= 0)) {
            throw Error("Only remove the priority-zero voter after both serving members can elect a primary.");
        }
        cfg.members = cfg.members.filter(member => member.host !== thirdName);
        reconfigure(cfg);
        return true;
    }
    if (!third) {
        const peerConfig = cfg.members.find(member => member.host === peerName);
        // A legacy standby can vote but may have priority zero. Both web hosts must be electable.
        peerConfig.priority = Math.max(1, peerConfig.priority);
        const nextID = Math.max(...cfg.members.map(member => Number(member._id))) + 1;
        cfg.members.push({_id:nextID, host:thirdName, priority:0, votes:0});
        reconfigure(cfg);
        return false;
    }
    if (third.priority !== 0 || cfg.members.some(member => member.host !== thirdName && member.priority <= 0)) {
        throw Error("The third member must stay priority zero and both serving members must be electable.");
    }
    if (third.votes === 1) return threeVoters(cfg);
    const synced = result.members.find(member => member.name === thirdName);
    const committed = result.optimes?.lastCommittedOpTime?.ts;
    const applied = synced?.optime?.ts;
    const durable = synced?.optimeDurable?.ts;
    if (!synced || synced.health !== 1 || synced.state !== 2 ||
            !committed || !applied || !durable ||
            applied.compare(committed) < 0 || durable.compare(committed) < 0) return false;
    third.votes = 1;
    reconfigure(cfg);
    return true;
}

function markQuorum() {
    if (!status().threeReady) throw Error("Wait for all three data voters before enabling the quorum probe.");
    const result = mongo.getDB(dbNames[0]).runCommand({
        update:"__pilot_ha",
        updates:[{q:{_id:"quorum"}, u:{$set:{enabled:true}}, upsert:true}],
        writeConcern:{w:"majority", j:true, wtimeout:5000}
    });
    if (result.ok !== 1 || result.writeConcernError || result.writeErrors?.length) {
        throw Error("Could not persist the pilot's majority probe document.");
    }
}

function quorum() {
    const cfg = command({replSetGetConfig:1}).config;
    if (!threeVoters(cfg)) throw Error("The expected three voting data members are not configured.");
    const session = mongo.startSession({causalConsistency:false});
    try {
        const result = session.getDatabase(dbNames[0]).runCommand({
            find:"__pilot_ha", filter:{_id:"quorum"}, hint:"_id_", limit:1, singleBatch:true,
            readConcern:{level:"linearizable"}, maxTimeMS:2200
        });
        if (result.ok !== 1 || result.cursor?.firstBatch?.[0]?.enabled !== true) quit(75);
    } finally {
        session.endSession();
    }
    const status = command({replSetGetStatus:1});
    const primary = status.members.find(member => member.self && member.state === 1);
    if (!primary || !replicaNames.includes(primary.name)) quit(75);
    const healthy = replicaNames.filter(name => healthyMember(status.members.find(member => member.name === name))).length;
    print(JSON.stringify({
        writable:true, db_reachable:true, local_primary:primary.name === host,
        recoverable:false, replication:healthy === 3 ? "three-copies" : "degraded-majority",
        lag_seconds:null, maintenance:false, primary:primary.name, healthy_members:healthy
    }));
}

function restoreLayout() {
    let cfg;
    try {
        cfg = command({replSetGetConfig:1}).config;
    } catch (error) {
        if (error.code === 94 || /no replset config has been received|not yet initialized/i.test(String(error))) {
            return "uninitialized";
        }
        throw error;
    }
    const addresses = cfg.members.map(member => member.host);
    if (cfg._id !== "testnews" || !addresses.includes(host) ||
            addresses.length > 2 || (addresses.length === 2 && !addresses.includes(peerName))) {
        throw Error("Unknown pilot MongoDB replica layout.");
    }
    return addresses.length === 1 ? "single" : "pair";
}

function changePeer() {
    const cfg = command({replSetGetConfig:1}).config;
    const peer = cfg.members.find(member => member.host === peerName);
    if (cfg.members.length > 2 || (!peer && cfg.members.length !== 1)) {
        throw Error("Unexpected pilot MongoDB member layout.");
    }
    if (!peer) {
        const nextID = Math.max(...cfg.members.map(member => Number(member._id))) + 1;
        cfg.members.push({_id:nextID, host:peerName, priority:0, votes:0});
    } else {
        const secondary = command({replSetGetStatus:1}).members.find(member => member.name === peerName);
        if (!secondary || secondary.health !== 1 || secondary.state !== 2) {
            quit(75);
        }
        if (peer.votes === 1) return;
        peer.votes = 1;
    }
    cfg.version++;
    command({replSetReconfig:cfg});
}

switch (env.PILOT_MONGO_ACTION) {
    case "ping":
        command({ping:1});
        break;
    case "init": {
        const layout = restoreLayout();
        if (layout === "pair") {
            throw Error("Refusing to initialize an existing MongoDB replica layout.");
        }
        if (layout === "uninitialized") {
            command({replSetInitiate:{_id:"testnews", members:[{_id:0, host, votes:1, priority:1}]}});
        }
        break;
    }
    case "restore-layout":
        print(restoreLayout());
        break;
    case "user":
        if (!admin.getUser(env.PILOT_MONGO_APP_USERNAME)) {
            admin.createUser({
                user: env.PILOT_MONGO_APP_USERNAME,
                pwd: env.PILOT_MONGO_APP_PASSWORD,
                roles: dbNames.map(db => ({role:"readWrite", db}))
            }, {w:"majority", j:true, wtimeout:5000});
        }
        break;
    case "status":
        print(JSON.stringify(status()));
        break;
    case "add-voter":
        if (!changeThirdMember(false)) quit(75);
        break;
    case "remove-voter":
        if (!changeThirdMember(true)) quit(75);
        break;
    case "mark-quorum":
        markQuorum();
        break;
    case "quorum":
        quorum();
        break;
    case "peer":
        changePeer();
        break;
    case "durability":
        command({
            setDefaultRWConcern:1,
            defaultWriteConcern:{w:"majority", j:true, wtimeout:5000},
            writeConcern:{w:"majority", j:true, wtimeout:5000}
        });
        break;
    case "elect-peer": {
        const cfg = command({replSetGetConfig:1}).config;
        if (!status().allReady) throw Error("Both voting replicas must be ready before changing primary.");
        const result = mongo.getDB(dbNames[0]).runCommand({
            update:"__pilot_ha",
            updates:[{q:{_id:"handover"}, u:{$set:{recorded_at:new Date()}}, upsert:true}],
            writeConcern:{w:"majority", j:true, wtimeout:5000}
        });
        if (result.ok !== 1 || result.writeConcernError || result.writeErrors?.length) {
            throw Error("Cannot confirm the handover marker on both replicas.");
        }
        // MongoDB rejects an ordinary reconfiguration that makes the current primary
        // ineligible. Prefer the rebuilt peer, then relinquish leadership normally.
        for (const member of cfg.members) member.priority = member.host === peerName ? 2 : 1;
        cfg.version++;
        command({replSetReconfig:cfg});
        if (command({hello:1}).isWritablePrimary) {
            command({replSetStepDown:90, secondaryCatchUpPeriodSecs:10});
        }
        break;
    }
    case "sealed-point": {
        const result = command({replSetGetStatus:1});
        const concern = command({getDefaultRWConcern:1, inMemory:true}).defaultWriteConcern;
        if (concern?.w !== "majority" || concern.j !== true) {
            throw Error("The old replica set must confirm writes on both disks.");
        }
        const head = mongo.getDB("local").getCollection("oplog.rs").find().sort({$natural:-1}).limit(1).toArray()[0];
        if (result.myState !== 2 || !head?.ts ||
                EJSON.stringify(result.optimes.appliedOpTime.ts) !== EJSON.stringify(head.ts) ||
                EJSON.stringify(result.optimes.durableOpTime.ts) !== EJSON.stringify(head.ts)) {
            throw Error("The standby still has unapplied or undurable replication operations.");
        }
        break;
    }
    case "lock":
        command({fsync:1, lock:true});
        break;
    case "unlock":
        command({fsyncUnlock:1});
        break;
    case "empty":
        if (dbNames.some(name => mongo.getDB(name).getCollectionNames().length > 0)) quit(1);
        break;
    case "manifest": {
        const result = {};
        for (const name of dbNames) {
            const database = mongo.getDB(name);
            result[name] = {};
            for (const info of database.getCollectionInfos({type:"collection"}).sort((a,b) => a.name.localeCompare(b.name))) {
                // fsync lock or stopped writers keeps the source document counts stable.
                result[name][info.name] = database.getCollection(info.name).countDocuments({});
            }
        }
        print(JSON.stringify(result));
        break;
    }
    case "drop-test-data":
        for (const name of dbNames) {
            if (!mongo.getDB(name).dropDatabase({w:"majority", j:true, wtimeout:5000}).ok) quit(1);
        }
        break;
    default:
        throw Error("Unknown pilot MongoDB action");
}
