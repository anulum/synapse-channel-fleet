<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Per-peer wire compatibility

The Core transport negotiates the wire version during each successful peer
connection. Fleet records that result for operators; it does not implement a
second compatibility policy.

## Authoritative policy

Core owns the local wire version, legacy fallback, effective version, and
warning text. Its current negotiate-down policy is:

| Peer advertisement | Effective version | Operator result |
| --- | --- | --- |
| equal to local | local | compatible, no warning |
| omitted or malformed | minimum of local and Core's legacy fallback | warning |
| older than local | peer version | warning |
| newer than local | local version | warning |

Fleet copies Core's `ProtocolNegotiation` only after a successful fetch. The
copied warning is capped at 200 characters before persistence or display.
Fleet never upgrades, rejects, or rewrites a connection based on these status
fields; any enforcement remains in Core.

## Status contract

Each peer in `sync status --json` has one additive optional field:

```json
{
  "wire_compatibility": {
    "local_version": 7,
    "peer_version": 2,
    "effective_version": 2,
    "warning": "peer wire protocol version 2 is older than local version 7; using compatibility version 2",
    "observed_at": 1783663000.0
  }
}
```

`peer_version` is `null` when Core received no usable advertisement. The whole
object is `null` until Fleet has a valid successful observation. Older status
snapshots that omit the field remain readable and render no wire label.

Text status derives age from `observed_at`:

```text
hubB: cursor=42 failures=0 last_error=None wire=local:7/peer:2/effective:2 age=8s
  ! wire compatibility: peer wire protocol version 2 is older than local version 7; using compatibility version 2
```

A transport failure preserves the last successful object and its original
`observed_at`. Its increasing age distinguishes retained evidence from a fresh
negotiation; a failed attempt never replaces it with an invented value.

## Doctor semantics

`synapse-fleet doctor` prefers the current successful probe negotiation. If a
probe cannot provide a valid negotiation, it retains the daemon's last valid
status observation for that peer. Live negotiations do not replace the daemon
status freshness requirement: missing, stale, future-dated, or wrong-identity
status remains attention-required. See [deployment diagnosis](public-api.md#deployment-diagnosis).

Doctor JSON carries the same `wire_compatibility` object plus a derived
`wire_compatibility_age_seconds`. Text output prints the same local, peer,
effective, and age label as sync status.

A legacy, older, or newer peer adds a `wire compatibility: ...` warning. It
does not set `reachable=false`, create a transport error, or label the peer
`UNREACHABLE`; reachability continues to describe the network probe. Because
doctor treats any operator warning as attention-required, its command exit is
non-zero until the version warning is resolved or deliberately accepted by the
operator.

## Operator procedure

1. Inspect both the version relation and observation age.
2. Confirm the peer package and release when a warning is fresh.
3. Resolve connectivity first when the observation is stale and the peer is
   unreachable; the retained version may no longer describe the remote
   process.
4. Upgrade the older side through its normal release procedure. Do not edit
   Fleet status JSON or treat `effective_version` as a configuration knob.
