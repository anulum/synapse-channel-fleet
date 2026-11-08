<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Attachment transfer between hubs

`synapse-fleet attachment fetch` brings one object that the owner of a peer
hub granted to this hub into a verified local file, and records the transfer.

The source owner decides what may leave the source. Core's recipient-granted
peer reads (wire version 6, Core 0.99.36 and later) serve an object only when
the source's `--attachment-recipient-policy` names this hub, the project and
the exact digest, and only until the grant expires; the source's peer serving
policy must also grant `read` for that project. Fleet adds the consumer's half:
staging, resumption, the complete-digest check and the record.

```bash
synapse-fleet attachment fetch --config /etc/synapse-fleet/fleet.json \
  --peer hub-a --scope PROJECT --digest <sha256> --out ./evidence.bin
```

- **Peer.** `--peer` is a configured Fleet peer. Its id is the source hub id,
  as for claim forwarding. Its URI, token file, client certificate and trust
  configuration are the ones the sync daemon uses; this hub presents its
  `local_id`, the recipient the grant names, and signs its registration with the
  configured identity key when there is one.
- **Staging.** Chunks of at most 32 KiB are appended to an owner-only file under
  `<state_dir>/attachments/staging/<project>/`. A rerun for the same source,
  project, digest and length resumes at the staged size; any difference starts
  again. A chunk at an unexpected offset or past the announced length stops the
  fetch.
- **Verification.** At the end the assembled length and SHA-256 must equal the
  object; otherwise the staging is discarded and nothing is written. The output
  is a new owner-only file; an existing path is refused.
- **Record.** `<state_dir>/attachments/receipts/<digest>-<time>.json` names the
  source and recipient hubs, project, digest, length, media type, provenance,
  the source's expiry, the chunk count, where a resume started, the times and the
  output path. It holds no token, key or certificate.

Exit codes: `0` fetched, `1` the source did not serve the object (a refusal, an
expired or revoked grant, or an unreachable source; the staging is kept, and
`--discard` removes it), `2` configuration, licence or local storage failure,
`3` the assembled bytes did not match (the staging is discarded). `--json`
prints one document.

A grant revoked during a transfer stops it at the next chunk, because the source
checks the grant on every request. Objects are at most 8 MiB, Core's bound.
Committing the fetched object into this hub's own attachment store is a separate
step that this release does not perform.
