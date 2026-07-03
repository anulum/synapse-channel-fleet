<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Deployment — SYNAPSE fleet sync daemon (headless)

Runs on any hub host (validated for the headless ML350 story: CLI +
systemd, no display). Install from the private index; the daemon is
read-only against peers and needs only outbound WebSocket.

```bash
# 1. system user + install (once)
adduser --system --group --home /opt/synapse-fleet synapse-fleet
python3 -m venv /opt/synapse-fleet/.venv
# private index per the D6 install story (scoped credential from the vault)
/opt/synapse-fleet/.venv/bin/pip install \
  --index-url https://LICENSEE:TOKEN@remanentia.com/wheels/simple/ \
  synapse-channel-fleet

# 2. per-identity environment file (once)
install -d -m 0750 /etc/synapse-fleet
cat > /etc/synapse-fleet/hubA.env <<'ENV'
FLEET_PEERS=--peer hubB=wss://hub-b.example:8876 --peer hubC=wss://hub-c.example:8876
FLEET_TOKEN=--token REPLACE_WITH_PEER_TOKEN
ENV
chmod 0640 /etc/synapse-fleet/hubA.env

# 3. systemd template instance (once)
cp /opt/synapse-fleet/.venv/.../deploy/synapse-fleet-sync@.service \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now synapse-fleet-sync@hubA

# 4. verify
/opt/synapse-fleet/.venv/bin/synapse-fleet sync status \
  --state-dir /var/lib/synapse-fleet/hubA --json
```

State (mirror + cursors + status) lives under
`/var/lib/synapse-fleet/<identity>/`, managed by systemd `StateDirectory`.
A restart replays the mirror and resumes polling exactly past it.
