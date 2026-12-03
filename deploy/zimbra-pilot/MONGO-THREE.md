# Three-member Testnews replica set

Use three distinct hosts with one durable MongoDB volume each. Only two hosts run the web application. The third MongoDB member votes and holds a complete copy of both Testnews databases, but cannot become primary. Normal MongoDB elections replace the pairing and restore-based takeover used by the legacy pilot.

## Private configuration

- Keep the two existing MongoDB member names and their port, `27117`. Each host sets `PILOT_MONGO_MEMBER` and `PILOT_MONGO_LISTEN` to its own alias and private address. Set `PILOT_MONGO_PEER` and `PILOT_MONGO_PEER_ADDRESS` to one peer, and `PILOT_MONGO_THIRD` and `PILOT_MONGO_THIRD_ADDRESS` to the remaining peer. On either web host, the last two variables describe the data-only voter. On the data-only host, they describe the second web host. Each alias must resolve to the same underlying MongoDB member from all three hosts.
- Use a private LAN where available. If the data-only host is reachable only over Tailscale, use its Tailscale address for its alias on both web hosts. The data-only host resolves the original hosts' aliases to their Tailscale addresses. On each web host render the `edge/testnews-mongo-tail.*.in` units with the local LAN and Tailscale addresses. The socket forwards TLS to the LAN-only Docker listener and can start without the optional address present. Enable it after the old Docker Tailscale listener has stopped. At the pre-DNAT boundary allow the other web host over the LAN and the data-only peer over `tailscale0`. Restrict the data-only listener to the two approved peers on `tailscale0`.
- Use the same replica-set keyfile and MongoDB trust root on all three machines. Provision the third member with an individual server key and a certificate containing its stable MongoDB alias. Supply the pinned MongoDB image, credentials and required secrets through protected files. Set `PILOT_MONGO_ONLY=1` in the third host's `transport.env`; the standalone Compose file needs MongoDB settings only.

## Migration

1. Verify the encrypted Testnews snapshot and preserve the current pilot settings and volume names. Pause writers on both web hosts and disable the legacy lease, recovery, and fencing services before changing replica membership. Verify the legacy paired MongoDB servers are still reachable and that no recovery transition is pending.
2. Stage the controls and configuration on the three hosts. Recreate only the pilot MongoDB service on each web host using `./pilot-mongo replica` to apply the host mappings. Verify the existing pair has a live primary before proceeding. Use the same command on the data-only host to start its empty volume. Leave replica initialization to the existing set.
3. On the current MongoDB primary, identified by `./pilot-mongo local-primary`, run `./pilot-mongo add-voter`. This uses ordinary replica-set reconfiguration to add the new member without a vote. It waits until the new secondary has applied and journaled the majority-committed position before enabling its vote. Both web-node members are eligible for MongoDB primary. A partial run can be resumed on the current primary with the same command.
4. Run `./pilot-mongo quorum` on both web hosts. The probe follows the elected primary, checks the three expected voting data members and reads the probe document with linearizable read concern. The generated application URI also follows the elected primary and uses `w=majority` and journaling. Resume writers through the new web, edge and job controls after those controls pass their checks.

Keep MongoDB backups tied to the current MongoDB primary when using the existing direct, locked backup procedure. A writable application connection from a secondary host does not mean that host's local MongoDB is the primary.

## Roll back membership

Pause Testnews writers on both web hosts, ensure the two original MongoDB members are healthy, and run `./pilot-mongo remove-voter` from the current MongoDB primary. The command refuses to proceed if it cannot verify the original pair. Once the pair is writable again, restore the prior pilot settings and controls. Keep the third member's data volume and migration snapshot until the return is verified. Use a separately prepared fresh replica for a full data restore rather than restoring over the live three-member set.
