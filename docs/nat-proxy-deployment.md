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

```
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
     "peers": {
       "hubA": {
         "domain_id": "hub-a.example",
         "namespace": "SYNAPSE-CHANNEL",
         "signing_key_id": "ed25519:hub-a-2026",
         "certfile": "/etc/synapse-fleet/pins/hub-a.pem"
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

5. **Validate** with the doctor — reachability, cursor lag, certificate
   expiry, and the clock skew measured through the proxy:

   ```bash
   synapse-fleet doctor \
     --state-dir /var/lib/synapse-fleet/hubB --local-id hubB \
     --peer hubA=wss://hub-a.example \
     --trust-config /etc/synapse-fleet/trust.json \
     --max-clock-skew 2.0
   ```

A wrong or stale pin fails closed: the TLS handshake is refused, the poll
records a failure, and the cursor does not advance. `sync status` shows the
failure and `doctor` names the certificate error.

## 4. Rotating the proxy certificate

Rotation is the standard zero-downtime pin ceremony (a peering accepts a
SET of pins) — accept the incoming certificate alongside the current one,
swap it on the proxy, then drop the retired pin:

```bash
synapse-fleet federation add-pin    --federation-store F --domain hub-a --certfile new.pem
# deploy new.pem/new.key on the proxy, reload Caddy
synapse-fleet federation remove-pin --federation-store F --domain hub-a --certfile old.pem
```

Sync never pauses: polls made while both pins are accepted succeed with
either certificate.

## Validation in this repository

`tests/test_proxy_deployment.py` stands up this exact shape with real
parts — a live core hub on loopback, a real TLS-terminating WebSocket
reverse proxy presenting the pinned certificate, and the fleet's pinned
transport dialling through it. It proves the sync pull drains the hub
through the middlebox, that the per-peer clock-skew record survives
proxying, and that a mispinned proxy certificate fails the pull closed.
The proxy in the test is a python stand-in with the same TLS-termination
shape as the Caddyfile above; running against a real Caddy binary changes
nothing in the fleet configuration.
