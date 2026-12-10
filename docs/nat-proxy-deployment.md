<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# NAT/proxy deployment — hub behind a TLS-terminating reverse proxy

A hub that must be reachable across a NAT boundary or from the WAN does not
terminate TLS itself. It stays bound to loopback plaintext WebSocket, and a
reverse proxy on the edge host owns the public `wss://` endpoint:

```text
follower ──wss:// (pinned cert)──▶ reverse proxy ──ws:// 127.0.0.1:8876──▶ hub
           WAN / NAT boundary       TLS terminates      loopback only
```

Two consequences drive everything below:

- **The pinned certificate is the PROXY's certificate.** TLS ends at the
  proxy, so the certificate a follower pins in its trust config is the one
  the proxy presents — the hub itself never sees TLS.
- **The hub must stay loopback-only.** Bind it to `127.0.0.1` so the proxy
  is the single WAN surface; the bearer token still applies end to end
  (the proxy forwards frames, it does not authenticate).

## 1. Hub — loopback only

```bash
synapse hub --host 127.0.0.1 --port 8876 --db /var/lib/synapse/hub.db
```

Nothing about the hub changes for a proxy deployment; it serves plaintext
WebSocket on loopback exactly as on a trusted LAN.

### Identity behind the proxy

Core 0.99.31 refuses to start a hub bound off loopback, or declared
multi-seat, unless it runs with `--identity-trust` and
`--require-identity-binding`. This hub binds loopback, so that start-up check
does not apply. It is still reachable by every WAN client holding the bearer
token, and Core's security guide lists provisioned identity as required for an
internet-exposed hub behind a reverse proxy.

TLS ends at the proxy, so the hub never sees a follower's client
certificate. An unsigned follower is refused
(`identity binding denied … missing_signature`, close code 4013). Choose one:

- **Signed followers (Core 0.99.34).** Give the follower an identity key (the
  `identity` block in `fleet-configuration.md`). Enrol its public half on the
  hub for the follower's `local_id`, and name that key as `identity_key_id` in
  the hub's serving grant for `local_id`. The signature passes through the
  proxy, and the grant serves the follower on it. A signed follower whose grant
  does not name its key is admitted but receives empty snapshots, so check the
  grant when a proxied follower mirrors nothing.
- **Mutual TLS at the hub.** Serve TLS from the hub itself (`--tls-certfile`,
  `--tls-keyfile`, `--multihub-serving-policy`) with identity binding on, and
  give each follower its client certificate (see *Client mTLS identity
  contract* in `fleet-configuration.md`). The edge can still sit in front as
  a TCP/TLS passthrough (Caddy's layer-4 app, HAProxy `mode tcp`), because
  the hub then owns the handshake and sees the certificate.
- **Token-only followers.** Keep this proxy layout without identity binding.
  The bearer token is then the only authentication a follower passes, and any
  token holder can register as any name.

## 2. Proxy — Caddy terminating `wss://`

Caddy proxies WebSocket upgrades transparently; one site block suffices:

```caddyfile
hub-a.example {
    tls /etc/caddy/pins/hub-a.pem /etc/caddy/pins/hub-a.key
    reverse_proxy 127.0.0.1:8876
}
```

The certificate/key pair is operator-controlled (self-signed is fine —
followers pin it rather than walking a CA chain). Its SANs must cover the
hostname followers dial (`hub-a.example` here); a follower connecting to a
name outside the SANs fails the handshake even with the right pin.

Self-signed issue, if you need one:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout hub-a.key -out hub-a.pem -days 365 -nodes \
  -subj "/CN=hub-a" -addext "subjectAltName=DNS:hub-a.example"
```

## 3. Ceremony — getting the pin to the follower operator

1. **Export** the proxy's certificate (`hub-a.pem` — the certificate only,
   never the key).
2. **Distribute** it to each follower operator out of band and install it,
   e.g. `/etc/synapse-fleet/pins/hub-a.pem`.
3. **Pin** it in the follower's trust config — the `certfile` of the
   peering entry (see `deploy/README.md` for the full trust-config shape):

   ```json
   {
     "version": 1,
     "peers": {
       "hubA": {
         "domain_id": "hub-a.example",
         "namespace": "SYNAPSE-CHANNEL",
         "signing_key_ids": ["ed25519:hub-a-2026"],
         "certfiles": ["/etc/synapse-fleet/pins/hub-a.pem"]
       }
     }
   }
   ```

4. **Run** the daemon against the proxy endpoint, gated:

   ```bash
   synapse-fleet sync run \
     --state-dir /var/lib/synapse-fleet/hubB --local-id hubB \
     --peer hubA=wss://hub-a.example \
     --trust-config /etc/synapse-fleet/trust.json \
     --federation-store /etc/synapse-fleet/federation.json
   ```

5. **Validate** with the doctor — current daemon status, reachability, cursor
   lag, certificate expiry, and the clock skew measured through the proxy.
   Wait for a daemon cycle to write status; missing or older-than-300-second
   status produces exit 1 even when live peer probes succeed. Adjust the finite,
   nonnegative age limit with `--max-status-age SECONDS`; future-dated or
   wrong-identity status always produces a finding. See
   [deployment diagnosis](public-api.md#deployment-diagnosis).

   ```bash
   synapse-fleet doctor \
     --state-dir /var/lib/synapse-fleet/hubB --local-id hubB \
     --peer hubA=wss://hub-a.example \
     --trust-config /etc/synapse-fleet/trust.json \
     --federation-store /etc/synapse-fleet/federation.json \
     --max-clock-skew 2.0
   ```

   The trust config and federation store are one authority pair. Doctor exits
   `2` before reading either file or opening transport when either option is
   supplied alone; a store-only invocation is not an ungated fallback.
   `--max-clock-skew` must be finite and nonnegative; malformed thresholds are
   rejected before journal or transport work instead of disabling skew alerts.
   Each repeated `--peer` must name a distinct peer id; duplicate ids are
   rejected before state or transport because one id owns one durable mirror.

A wrong or stale pin fails closed: the TLS handshake is refused, the poll
records a failure, and the cursor does not advance. `sync status` shows the
failure and `doctor` names the certificate error.

## 4. Rotating the proxy certificate

Rotation keeps old and new policy plus certificate files in explicit overlap:

```bash
# 1. accept the incoming material in the federation store
synapse-fleet federation add-pin --federation-store F --domain hub-a --certfile new.pem
synapse-fleet federation add-key --federation-store F --domain hub-a --key-id new-key
# 2. add new.pem/new-key beside old.pem/old-key in trust.json
# 3. deploy new.pem/new.key on the proxy and reload Caddy
# 4. retire the old store material, then remove it from trust.json
synapse-fleet federation remove-pin --federation-store F --domain hub-a --certfile old.pem
synapse-fleet federation remove-key --federation-store F --domain hub-a --key-id old-key
```

The running daemon detects each generation change before its next request.
Polls made during overlap accept either certificate; after step 4 the retired
certificate and signing key are denied without a restart.

## Validation in this repository

`tests/test_proxy_deployment.py` stands up this exact shape with real
parts — a live core hub on loopback, a real TLS-terminating WebSocket
reverse proxy presenting the pinned certificate, and the fleet's pinned
transport dialling through it. It proves the sync pull drains the hub
through the middlebox, that the per-peer clock-skew record survives
proxying, and that a mispinned proxy certificate fails the pull closed.
Those two tests give the hub a serving policy whose peer certificate is
injected, because a TLS-terminating proxy forwards none; they prove the
transport through the middlebox, not certificate-based peer admission. A third
test runs the hub with identity binding and an identity-key serving grant
behind the same proxy, reading certificates with the production reader. It
proves that the unsigned follower is refused, that the follower signing with
the granted key drains the journal, and that one signing with another enrolled
key is served nothing. `tests/test_identity_bound_peer.py` also runs the
packaged `synapse-fleet sync run` with the config `identity` block and no
client certificate against a packaged identity-bound hub.
`tests/test_identity_bound_peer.py` proves the supported alternative: a
packaged hub with a declared multi-seat profile and identity binding serves
the packaged `synapse-fleet sync run` over real mutual TLS.
`tests/test_live_trust_reload.py` adds one persistent daemon and rotates the
live proxy certificate plus policy/key material while that daemon remains
running; it also proves corrupt and unreadable updates fail closed.
The proxy in the test is a python stand-in with the same TLS-termination
shape as the Caddyfile above; running against a real Caddy binary changes
nothing in the fleet configuration.
