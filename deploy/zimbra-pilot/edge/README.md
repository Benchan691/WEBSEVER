# Testnews HTTPS edge on the private LAN

Use two edge peers on the same layer 2 network. Both run this independent HAProxy service. HAProxy calls `GET /readyz` on both Testnews web nodes over verified TLS on TCP `19103`, prefers the primary, and routes to the standby after three failed checks. It delivers a local `503` with `Retry-After` if neither application is ready. Keepalived moves the HTTPS virtual IP when an edge becomes unreachable. It checks the local proxy without using the application or MongoDB, allowing it to serve the maintenance response during a database outage. The VIP stays with the current edge when the other peer returns.

Only the dedicated VIP and the optional local Tailscale IP bind TCP `443`. The systemd sockets use `FreeBind=yes` so the service does not need the floating IP or Tailscale to be present at startup. They forward TLS unchanged to HAProxy on loopback TCP `19443`. The host firewall must enforce network and interface restrictions since the local socket forwarder does not preserve the remote IP for HAProxy. Testnews uses its existing application login at either address.

## Stage and validate each edge

1. Reserve a dedicated VIP in IPAM or exclude it from DHCP. Confirm both peers share the subnet and neither addresses, TCP ports nor the VRRP ID conflict with any existing service. Configure the pilot firewall to allow VRRP IP protocol `112` on the LAN interface from the other edge, HTTPS on the VIP from approved LAN sources, and optional HTTPS on the Tailscale IP through the designated interface and ACL. Limit direct backend TCP `19103` to the two edge peers at the Docker forwarding boundary or before destination NAT. Keep the existing production HTTPS listener and production application port unchanged.
2. Run the renderer on each node with its LAN interface, its `--identity`, the same reserved addresses and VRRP ID, and its own optional `--tailscale-ip`. Example addresses below are documentation placeholders. Use the actual Ubuntu HAProxy and Keepalived executables to validate; the generic package units should not claim any production listener or VRRP instance.

   ```sh
   python3 render.py --output ./testnews-edge-stage --identity primary \
     --interface ens160 --lan 192.168.50.0/24 --vip 192.168.50.43 \
     --primary 192.168.50.40 --standby 192.168.50.23 --vrid 143 \
     --primary-name pilot-primary.testnews.internal \
     --standby-name pilot-standby.testnews.internal
   ```

3. Stage the generated config and script under `/etc/testnews-edge`, root owned, with `check-edge` executable and its directory not writable by non-root accounts. Install the rendered units under `/etc/systemd/system`. Provision each node's `frontend.pem` with its leaf certificate, chain, and private key. The leaf must have an IP SAN for the shared VIP and, if configured, that node's Tailscale IP. Both edges use the same trusted `client-ca.pem` for the local frontend probe. `backend-ca.pem` contains the CA that signed the private backend certificates; the DNS SANs of those certificates must match the renderer arguments. Set `frontend.pem` to mode `0640` owned by `root:haproxy`. The CA files do not contain private keys. Keep the CA signing keys off the application nodes.
4. Validate the policy files before enabling anything. The private backends should return an HTTP `200` to `/readyz` on each node while ready and an HTTP `503` when MongoDB cannot accept majority writes. Check using the backend CA and the correct backend DNS SAN, with `curl --resolve` if there is no private DNS.

   ```sh
   sudo -u haproxy haproxy -c -f /etc/testnews-edge/haproxy.cfg
   sudo keepalived --config-test --use-file=/etc/testnews-edge/keepalived.conf
   sudo systemd-analyze verify /etc/systemd/system/testnews-edge*.service /etc/systemd/system/testnews-edge*.socket
   ```

## Activate and recover

1. Reload systemd and start `testnews-edge.service` and `testnews-edge-vip.socket` on both nodes. The VIP is not advertised until the corresponding Keepalived service starts. Start and enable the optional `testnews-edge-tail.socket` only where that IP is available and its `443` is free. Run `/etc/testnews-edge/check-edge` locally on both nodes before enabling VRRP.
2. Start `testnews-edge-keepalived.service` on the primary edge first, then the standby. Confirm from an independent LAN client that exactly one peer owns the VIP and that the fixed HTTPS URL validates with `client-ca.pem`. Use enablement for the two edge packages and sockets only after the checks. Optional Tailscale IPs are node-specific access paths, not floating IPs.
3. Test both directions independently: stop only the test Web on one node, then verify traffic through the same VIP reaches the other ready node; stop only the active `testnews-edge-keepalived.service`, confirm the VIP moves and the proxy still works; then exercise missing application quorum in a pilot drill and check for `503`. A failed request in progress may need to be retried. Verify the two original application endpoints still behave as expected and the separate production endpoints remain unchanged. If reverting the edge, stop and disable the pilot Keepalived units and sockets. The edge does not own the application or its persistent data.
