# Release CITIC_VULNEWS

The regular production window starts at 03:30 Hong Kong time and ends at 05:30.
The coordinator checks for a signed GitHub Release. It runs on the designated
primary, and restricted peers accept requests over the existing private links.
An unavailable peer, stale backup, failed signature, or unhealthy replica
defers the release. Application rollback restores the retained files and image
IDs. MongoDB rollback uses the same rolling order and the existing volumes.

## Publish a change

1. In a clean checkout of the production branch containing this workflow, set
   the Cyberclawer commit and the previous approved versions in
   [release-inputs.json](release-inputs.json). Use full commit IDs. The tag
   fixes the web and operations source. For a MongoDB 7.0 patch, set the official
   pinned digest and rehearse mixed versions and the reverse upgrade before
   setting `mongo_rollback_verified` to `true`.
2. Commit the reviewed changes, create the next tag, and push it. GitHub Actions
   runs the checks and creates a draft with the four image archives and
   operations bundle.

   ~~~sh
   git tag citic-vulnews-v1.0.0
   git push origin refs/tags/citic-vulnews-v1.0.0
   ~~~

3. Review the draft and approve it from the computer holding the release key.

   ~~~sh
   python3 deploy/citic-vulnews/update/publish-release.py citic-vulnews-v1.0.0 \
     --key ~/.config/citic-vulnews/release-signing
   ~~~

   Keep the signing key with the maintainer. Rotate it by installing the new
   allowlisted public key on all three nodes before publishing with it. If a
   release failed after changing a node or was rolled back, publish a higher
   corrected tag.

## Update production from a terminal

Run `sudo citic-vulnews-update` on the coordinator and choose a mode.

- **1. 立即更新** starts a systemd job immediately, including outside the
  maintenance window. It continues if SSH disconnects. Release signature,
  image, health, and same-day backup checks still apply.
- **2. 維護窗口更新** starts the regular job when the window is open.
  Outside the window, it shows the next timer run in Hong Kong time. The
  timer checks for the newest eligible release at 03:30 each day.
- **0. 取消** closes the menu.

For a manual immediate update, view its results with
`sudo journalctl -u citic-vulnews-update-now.service -n 30 --no-pager`.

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
