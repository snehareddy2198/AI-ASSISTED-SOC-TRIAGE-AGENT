# ThreatSense deployment and verification

## Start here on this computer

Use Node 22.17 or 24 LTS and OpenSSL 3 (Git for Windows includes it). From the project directory run `npm ci` on a fresh copy and `npm run build` after source changes.

**Check the whole HTTPS path** with `npm run test:https`. It creates a disposable protected workspace, issues a test certificate, submits the same synthetic alert file twice through the Wazuh adapter and reads one High alert through a viewer session. It verifies the server certificate against the generated certificate, requires a secure session cookie and checks anonymous rejection. Nothing is installed in your browser trust store. This test does not use a real manager.

**Start your own workspace** with the following steps.

1. Run `npm run setup:secure` once. Save the three passwords and the ingest token privately. Skip this if you already have a protected workspace.
2. For a local HTTPS test run `npm run setup:tls` once, then `npm run https`. It binds to https://127.0.0.1:3001. The 30-day self-signed certificate is for tests. Browsers will warn unless they trust the certificate. Do not bypass certificate warnings. Use TS_TLS_KEY and TS_TLS_CERT to supply trusted files matching the local address.
3. For a classroom demo without certificate setup use `npm run secure` at http://127.0.0.1:3001 on your own computer. Run only one server per port. The demo command `npm run dev` uses a separate unprotected workspace.
4. Protect the key files in .threatsense and avoid syncing this directory to shared cloud folders. Losing the key prevents database recovery.

## One Linux VM for hosting

These are deployment templates. No cloud resources have been created. The app and Ollama stay on loopback. Caddy terminates public HTTPS. Use a dedicated test hostname and synthetic data until security and access policies have been reviewed.

1. Use an Ubuntu VM with persistent disk, a dedicated unprivileged threatsense user and group, Node 24 at /usr/bin/node, Caddy and optional local Ollama with llama3.2:3b. Point the hostname to the VM. Allow HTTPS and HTTP for certificate issuance. Restrict administration to trusted operators. Keep ports 3001 and 11434 private.
2. Place only project source and package files in /opt/threatsense. Exclude .git, .threatsense, data, tmp, output and local environment files. Build there as a deployment user with `npm ci` then `npm run build`. Keep application code read-only for the service user.
3. Create /var/lib/threatsense owned by threatsense with mode 0700. From that directory, as threatsense, run `node /opt/threatsense/server/setup.mjs` once in a private terminal. Save credentials privately. Protect and back up the database and configuration separately.
4. Install deploy/threatsense.service in /etc/systemd/system. Run `sudo systemctl daemon-reload` and `sudo systemctl enable --now threatsense`. Check `sudo systemctl status threatsense`. The unit requires HTTPS cookies. Keep the internal server on HTTP loopback behind Caddy.
5. Replace the entire placeholder in deploy/Caddyfile with the actual hostname. Merge the site into the existing Caddy configuration. Validate with `sudo caddy validate --config /etc/caddy/Caddyfile` and reload Caddy. Confirm the hostname has a valid certificate, anonymous /api/alerts returns 401, and a signed-in viewer can read alerts. Check /api/health and /api/ai/status while signed in. See [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https).
6. Before using operational data, arrange individual accounts, key rotation, monitoring, restore testing, load testing and a security review. To roll back, stop the service and restore the previous application build and matching protected backup.

## Connect a Wazuh manager

Follow the [Wazuh custom integration instructions](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html) for your installed manager. Test on a staging manager first.

1. On the manager install Node at /usr/bin/node. Copy scripts/forward-wazuh.mjs to /opt/threatsense/scripts/forward-wazuh.mjs. Install deploy/custom-threatsense as /var/ossec/integrations/custom-threatsense with Linux line endings, owner root, group wazuh and mode 0750.
2. Create /etc/threatsense/connector.json privately on the manager with owner root, group wazuh and mode 0640. Its format is `{"url":"https://YOUR_HOST/api/wazuh","token":"YOUR_INGEST_TOKEN"}`. Replace both values locally. Never commit the token. The file adapter reads the first argument as the Wazuh alert file and ignores other arguments. Remote endpoints require HTTPS. The forwarder does not follow redirects.
3. Back up the manager configuration and add deploy/wazuh.xml inside its ossec_config section, applying appropriate event filters for your environment. Validate and reload under your change process.
4. Check a known approved test event with agent name, source IP or destination user. Confirm its ID appears exactly once in the protected alerts API, the source reads Wazuh and the dashboard updates. Verify repeated delivery leaves the count unchanged. Monitor failed deliveries and replay missed events from the source. The adapter has no persistent retry queue.
5. Roll back by removing the integration entry and reloading the previous configuration. No live manager was available for this verification.
