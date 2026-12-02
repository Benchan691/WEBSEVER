# Testnews pilot

Run the Compose project `zimbra-pilot` on two private hosts. Configure their separate persistent MongoDB volumes and the same pinned application images. The pilot portal listens on loopback port 19100, and its HTTPS ingress on loopback port 19101. Keep the existing portal's port and deployment directory separate. Set up the two dedicated tagged Tailscale connectors for the same Service. Serve traffic from one approved connector at a time.

## Private configuration

- Keep host addresses, IDs, OAuth credentials, session keys, and test mailbox configuration in root-owned files on the hosts. Substitute deployment values into `ha.example.json` on the standby and install it as `ha.json`. Use the service and exact node IDs of the dedicated connectors. The OAuth client needs Services and Device Core scopes. Verify the standby management path and the pinned VM identity with a read-only vCenter account.
- Set `PILOT_MONGO_MEMBER`, `PILOT_MONGO_PEER`, `PILOT_MONGO_PEER_ADDRESS` and `PILOT_MONGO_LISTEN` in each host's Compose `.env`. Use distinct DNS aliases in the MongoDB certificates, TLS for traffic, a shared replica keyfile, and separate administrator and app credentials. Set the app image and infrastructure image pins in that file.
- Install `mongo-admin.env` on both hosts with `MONGO_INITDB_ROOT_USERNAME`, `MONGO_INITDB_ROOT_PASSWORD`, `PILOT_MONGO_APP_USERNAME` and `PILOT_MONGO_APP_PASSWORD`. Keep MongoDB's TLS key bundle and MongoDB member keyfile in `private/`, readable only by UID 999. Give both app containers the CA and private Operations API credentials. Set `PILOT_FAILOVER_URL`, `PILOT_FAILOVER_PORTAL_ORIGIN`, `PILOT_FAILOVER_TOKEN_FILE` and `PILOT_FAILOVER_CA_FILE` in `web.env` on both hosts. The configured portal origin is the public-facing private HTTPS origin.
- Install the standby public key in the primary's `transport-authorized-key` with the key options `restrict,command="<pilot-home>/remote-control"`. Render the restricted peer SSH listener with `./configure-transport "$PILOT_HOME" "$PRIMARY_ADDRESS" "$STANDBY_ADDRESS"` and enable its unit. On the standby, pin the primary's verified transport host key, set `PILOT_PEER`, `PILOT_SSH_KEY` and `PILOT_SSH_KNOWN_HOSTS` in `transport.env`. Set `PILOT_HA_SERVICE` and `PILOT_ENFORCE_BOOT_GATE=1` on both hosts.

## Initial migration

1. Stage unopened connectors and empty MongoDB replication storage. Take a final verified encrypted snapshot with the old pilot's web and crawler paused. Keep the old snapshot and volume for rollback.
2. With the new primary's role file set to `standby`, use `./pilot-mongo init` and `./backup restore /path/to/final.tar.age` on a fresh pilot volume. Start the standby replica with `./pilot-mongo replica`, then run `./pilot-mongo peer` from the new primary. Check that both copies are ready with `./pilot-mongo health`.
3. Start the standby controller with an alert-only policy and use `./pilot-ha start-primary` on the standby. Verify primary app readiness, retire the old pilot route and approve the new primary connector for the existing service. Test the HTTPS login, database contents and service route before enabling automatic policy.
4. Enable the nightly pilot backup timer on the standby and hourly crawler on the active host. Backups are encrypted, checked and retained for seven successful snapshots. When the primary is unavailable, the standby backs up its active local copy.

## Operate and recover

- In **Operations → Failover**, top admins set the number of failed checks and choose the policy. Check status locally on standby with `./pilot-ha status` or `journalctl -u zimbra-pilot-ha.service`. The standby persists settings independently of MongoDB. Record the cause of an isolation failure before promotion.
- Stop the pilot for maintenance using the controller's `./pilot-ha maintenance on` and `off` commands. To transfer the active role, use `./pilot-ha switch-to standby` from the standby. A standby takeover uses its latest local replica after verified isolation. Follow the persisted controller state if a promotion is interrupted.
- To return to the original primary, keep its pilot fenced and rebuild the primary replica with `./pilot-mongo rejoin`. Add the rebuilt primary from the active standby via `./pilot-mongo peer`. Verify synchronization before using `./pilot-ha switch-to primary` on the standby. After vCenter proved the primary off, fence the returned pilot through the restricted peer endpoint before reseeding it.
