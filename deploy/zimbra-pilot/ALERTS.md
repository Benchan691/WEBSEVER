# Testnews maintenance alerts

Top admins can manage outage emails in **Operations → Maintenance Alerts**. Enter To, CC, or BCC addresses on separate lines, or separate them with commas. To is required when delivery is enabled. Saving updates the recipient policy on the replica set. Each monitor keeps its last valid copy on disk when MongoDB is unreachable.

The monitor on the primary observes the standby. The monitor on the standby observes the primary, the third member, shared HTTPS, and the MongoDB write quorum. A host outage groups its local component failures. Three failed checks at 15 second intervals open an incident. Two successful checks close it. The monitor retries temporary SMTP failures with the same message ID and keeps the queue in its local systemd state directory.

## Provision on both web hosts

1. Copy the runtime files from `alerts/` to `/opt/testnews-maintenance-alerts`. Make `peer-status.py` executable. Create a virtual environment at `/opt/testnews-maintenance-alerts/venv` and install the pinned `requirements.txt` for each host's Python version. Give `testnews-watch` read and execute access to the root owned environment.
2. Create the unprivileged `testnews-watch` account with shell `/bin/sh` and a root owned home. Install the other monitor's dedicated SSH key in its root owned `authorized_keys`, using `restrict,from="<peer-LAN-IP>",command="/opt/testnews-maintenance-alerts/peer-status.py"`. Verify and pin the peer's SSH host key in `/etc/testnews-maintenance-alerts/known_hosts`. Install the outgoing SSH key as root-only `peer-key`.
3. Under `/etc/testnews-maintenance-alerts`, install `config.json` from the example and the MongoDB CA. Build a private `hosts` file from the host's existing name mappings plus the three deployed MongoDB aliases, the two backend certificate names, and any private SMTP hostname. The unit uses this file inside its own namespace. Configure the company relay, its authorized sender, and STARTTLS or implicit TLS. Use a trusted CA file for a private relay certificate. Both web hosts must be able to reach the relay.
4. Create a root-only `secrets.json` on both hosts with `mongo.username` set to `testnews_alerts_monitor` and `mongo.password` set to the same randomly generated 32-byte hex secret. For relays that require login, also include `smtp.username` and `smtp.password`. Run `provision_monitor.py` once as root with the monitor virtual environment and the same `BindReadOnlyPaths` mapping shown below. Pass `--config`, `--credentials` and `--admin-env` pointing to the pilot's existing `mongo-admin.env`. The script verifies the `testnews` replica set and grants read access to the quorum sentinel and alert settings.
5. Install and start `testnews-maintenance-alerts.service` on both web hosts. Set `PILOT_MAINTENANCE_ALERTS=true` and `PILOT_ALERT_PORTAL_ORIGINS` to the comma-separated approved HTTPS origins in both Testnews web environments. Recreate the standby web container first, confirm readiness, then update the primary.

## Verify and operate

Save a controlled address in **To** before enabling delivery. Run the following from each monitor host and confirm the message reached the expected inbox. The verification message works while automatic outage delivery is disabled.

```bash
sudo systemd-run --wait --pipe --collect \
  -p BindReadOnlyPaths=/etc/testnews-maintenance-alerts/hosts:/etc/hosts \
  -p InaccessiblePaths=-/run/nscd \
  /opt/testnews-maintenance-alerts/venv/bin/python /opt/testnews-maintenance-alerts/monitor.py \
  --config /etc/testnews-maintenance-alerts/config.json \
  --credentials /etc/testnews-maintenance-alerts/secrets.json \
  --identity /etc/testnews-maintenance-alerts/peer-key --send-test
```

To print the current health observations, use `--probe` in the same command. To inspect incident and SMTP status, use `sudo journalctl -u testnews-maintenance-alerts.service`. The journal reports acceptance counts and error categories. Recipient addresses are held in the protected settings and local cache.

For a planned pilot drill, disable outage emails in Operations and wait until both monitors log the new settings revision. Use a controlled SMTP sink to exercise delivery, or inspect the journal while running a pilot service drill. To roll back the monitor, disable the dashboard setting, stop its two units, and remove the portal feature flag when restoring the prior web image.
