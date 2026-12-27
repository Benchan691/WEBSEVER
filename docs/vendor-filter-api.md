# Vendor filter API integration

Set both environment variables to use the Vendor Filter API for inventory matching and CSV imports.

```sh
VENDOR_FILTER_API_URL=http://127.0.0.1:19183
VENDOR_FILTER_API_TOKEN_FILE=/absolute/path/to/owner-only-token-file
```

For the production Compose deployment, set `VENDOR_FILTER_API_URL` in
`private/web.env` on each web node. Provision the owner-only
`private/vendor-filter-token` and the trusted CA certificate
`private/vendor-filter-ca.pem` on both nodes before rollout. Compose mounts
these files read-only. The optional `VENDOR_FILTER_API_CA_FILE` setting adds
a private CA to the client trust store.

The URL must be an HTTPS origin or a loopback HTTP origin. The token file must be a regular, owner-only file. The process reads it at startup. Restart the portal after rotating the key. Create and revoke keys in the Vendor Filter panel.

The portal still applies its own database queries, source and date filters, ordering, pagination and delivery cursors. It sends candidate documents to the API in bounded batches and uses the returned match evidence. Reviews, automatic selection, report previews and newsletter matching use the shared matcher. WIZ newsletter delivery retains its existing inventory exemption.

With neither variable configured, the existing in-process matcher and CSV importer remain available for older deployments. With the API configured, failures return an error and do not bypass the filter. Setting only one variable prevents startup.

On the Mac test installation, the portal is at http://127.0.0.1:19100/ and the key panel is at http://localhost:19182/. The dedicated token is kept outside Git in the test runtime's private `conf` directory.
