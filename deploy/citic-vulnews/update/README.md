# Release CITIC_VULNEWS

The regular production window starts at 03:30 Hong Kong time and ends at 05:30.
The coordinator checks for a signed GitHub Release. It runs on the designated
primary, and restricted peers accept requests over the existing private links.
An unavailable peer, stale backup, failed signature, or unhealthy replica
defers the release. Application rollback restores the retained files and image
IDs. MongoDB rollback uses the same rolling order and the existing volumes.

## Publish a change

1. In [release-inputs.json](release-inputs.json), pin the full Cyberclawer
   commit ID and list the versions tested for direct upgrade in
   `compatible_from`. Include the highest published `citic-vulnews-vX.Y.Z`
   version. The tag fixes the web and operations source. Review MongoDB
   changes as described below.
2. Run the same read-only check as GitHub Actions with an authenticated
   GitHub CLI. Replace the example tag with the intended new version.

   ~~~sh
   tag=citic-vulnews-v1.1.2
   python3 -B deploy/citic-vulnews/update/release_policy.py "$tag"
   ~~~

   The check reads all release pages, ignores drafts, prereleases and
   unrelated tags, and compares version numbers numerically. Only the first
   release can use `installed-baseline` alone. An unavailable release history,
   a non-increasing target version or a missing upgrade path stops the build.
   Verify compatibility before adding a missing version.
3. Commit the reviewed changes, create the tag and push it. GitHub Actions
   checks the tagged inputs before building the four image archives and
   operations bundle for the draft.

   ~~~sh
   git tag "$tag"
   git push origin "refs/tags/$tag"
   ~~~

4. Review the draft and approve it from the computer holding the release key.
   The publisher checks the downloaded manifest, verifies every archive and
   queries GitHub again before signing. If another release appeared while the
   draft was waiting, check the new upgrade path and rebuild if necessary.

   ~~~sh
   python3 -B deploy/citic-vulnews/update/publish-release.py "$tag" \
     --key ~/.config/citic-vulnews/release-signing
   ~~~

   Keep the signing key with the maintainer. Rotate it by installing the new
   allowlisted public key on all three nodes before publishing with it. If a
   release failed after changing a node or was rolled back, publish a higher
   corrected tag.

## Review MongoDB changes

Review both the portal and the pinned crawler for changes to stored documents,
indexes and validators. The release author declares this decision in
`mongo_schema`. The check cannot infer it from application code.
Use `{"changed": false}` when the schema is unchanged. For a schema change,
include both plans in the signed manifest. This example covers a field rename.

```json
{
  "changed": true,
  "migration": "Keep the old field, backfill the new field in batches and compare counts.",
  "rollback": "Restore the old reader and keep both fields until writes have been reconciled."
}
```

Plans appear in public release metadata. Keep credentials and private data out
of them. The publisher displays both plans and stops before signing unless the
reviewer adds `--confirm-mongo-plans`. This approval does not run a migration.
For a MongoDB 7.0 binary patch, pin the official digest and rehearse mixed
versions and the reverse upgrade before setting `mongo_rollback_verified` to
`true`. Schema review and binary rollback verification are independent.

### Apply the newsletter indexes

For a release containing the newsletter index migration, declare the additive
index change and application rollback plan in `mongo_schema`. Run the migration
during the maintenance window before the web rollout. Use `cluster.js` from the
verified release's `ops.tar.gz` on a CITIC_VULNEWS MongoDB host, in the Compose
project directory. The tools service uses the existing MongoDB admin credential.

~~~sh
set -o pipefail
verified_ops_archive=/path/to/verified/ops.tar.gz
run_newsletter_index_migration() {
    tar -xOzf "$verified_ops_archive" cluster.js |
        docker compose run --rm --no-deps -T \
            -e CITIC_MONGO_ACTION=newsletter-indexes \
            -e "CITIC_NEWSLETTER_INDEX_MODE=$1" \
            --entrypoint mongosh tools --norc --nodb --quiet --file /dev/stdin
}
run_newsletter_index_migration plan
run_newsletter_index_migration apply
run_newsletter_index_migration verify
~~~

Run each step after the preceding command succeeds. The plan shows which
indexes are ready, missing, building or in conflict. The apply step requires
three healthy MongoDB members. After an interruption, use the plan to check
ongoing builds and rerun apply once they finish. Start the web rollout once
verification succeeds. An application rollback keeps these additive indexes
and the existing delivery history, including saved group members and cursors.

## Inspect production

On the coordinator:

~~~sh
sudo citic-vulnews-update check
sudo citic-vulnews-update status
systemctl list-timers citic-vulnews-update.timer
sudo journalctl -u citic-vulnews-update.service --since today
~~~

Use `sudo citic-vulnews-update rollback` to recover an interrupted transaction
or restore the last verified compatible version. `check` only inspects the
running system. `run` follows the configured maintenance window. A partially
completed update is recovered before another version can start. The per-node
watchdog expires crawler, backup, and edge holds if the coordinator disappears.
It only returns a web backend to service after its direct TLS readiness passes.

The host configuration stays in `/etc/citic-vulnews-update`. It includes the
project directory and role, VIP, and private topology. The controller config
adds repository, peer addresses and window. Establish pinned SSH host keys in
`peer-known-hosts` alongside the controller key and use `install.py` from a
trusted checkout with the site configuration and public keys. For a web node,
install the runtime socket with `install.py edge-socket` while the verified
peer holds the VIP. Run `citic-vulnews-update initialize` and enable the
coordinator timer after the three node checks pass.

The roll forward keeps one web backend serving and two MongoDB voters
available. An election can briefly delay writes. Old web images that predate
the scheduler lock are guarded by the existing delivery attempt ledger and
durable job leases. New web images share the local scheduler lock with the
updater so a new scheduled send cannot begin during the replacement.
