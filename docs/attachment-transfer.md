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
hub granted to this hub into a verified local file, this hub's own attachment
store, or both, and records the transfer.

The source owner decides what may leave the source. Core's recipient-granted
peer reads (wire version 6, Core 0.99.36 and later) serve an object only when
the source's `--attachment-recipient-policy` names this hub, the project and
the exact digest, and only until the grant expires; the source's peer serving
policy must also grant `read` for that project. Fleet adds the consumer's half:
staging, resumption, the complete-digest check and the record.

```bash
synapse-fleet attachment fetch --config /etc/synapse-fleet/fleet.json \
  --peer hub-a --scope PROJECT --digest <sha256> --out ./evidence.bin
synapse-fleet attachment fetch --config /etc/synapse-fleet/fleet.json \
  --peer hub-a --scope PROJECT --digest <sha256> --import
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
- **One transfer per object at a time.** A transfer holds an exclusive lock on
  `<digest>.lock` beside the staging from preparation to cleanup, through the
  download, the check, the import, the output and the receipt. A second transfer
  of the same object, from the same source or another, and `--discard`, are
  refused (exit `2`) while it runs, so nothing can replace bytes that were
  already checked. The kernel releases the lock when the holder exits, also after
  a crash; the small lock file is kept on purpose.
- **Verification.** At the end the assembled length and SHA-256 must equal the
  object; otherwise the staging is discarded and nothing is written. The output
  is a new owner-only file; an existing path is refused.
- **Import.** With `--import`, the verified bytes are committed into this hub's
  attachment store before any `--out` file is written, through the
  [`local_hub` configuration](fleet-configuration.md#local-hub-for-attachment-imports).
  The committing identity is `<project>/<agent>`; the upload is Core's signed
  `attachment_begin`, one `attachment_chunk` per 32 KiB at the exact next offset,
  and `attachment_commit`, which re-hashes the bytes on the hub. The local
  provenance is `fleet-transfer:<source hub id>`, the media type is the source's,
  and the local expiry is the source's, capped at Core's 365 days on this hub's
  clock. A failure after the begin aborts the upload. An object the local store
  already holds is reported as `already_present`, so a rerun is safe.
- **Record.** `<state_dir>/attachments/receipts/<digest>-<time>-<random>.json`
  (schema 2) names the source and recipient hubs, project, digest, length, media
  type, the source's provenance and expiry, the chunk count, where a resume
  started, the times, the output path (`null` for an import only) and
  `local_commit`: `null`, or the state, identity, project, digest, length, media
  type, provenance and expiry the local hub committed. Two transfers that finish
  in the same second keep separate receipts. It holds no token, key or
  certificate.

Exit codes: `0` done, `1` the source did not serve the object (a refusal, an
expired or revoked grant, or an unreachable source; the staging is kept, and
`--discard` removes it), `2` configuration, licence or local storage failure,
`3` the assembled bytes did not match (the staging is discarded), `4` the local
hub did not commit the verified object (refused, unreachable or silent; the
staging is kept, nothing is written to `--out`, and a rerun re-checks the grant
and imports again). `--json` prints one document. At least one of `--out`,
`--import` and `--discard` is required; `--discard` stands alone.

A grant revoked during a transfer stops it at the next chunk, because the source
checks the grant on every request, and a pinned peer's local federation store
is likewise re-checked before start and before every chunk so local peering
revocations or expiries halt transfers immediately (exit `2`). A rerun after a
refused import also asks the source again, so a grant revoked in between stops
the import. Objects are at most 8 MiB, Core's bound.
