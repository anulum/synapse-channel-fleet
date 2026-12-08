<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — physical cross-hub validation
-->

# Cross-hub validation

This page records the physical Linux qualification of cross-hub federation: what
it exercised, its network and recovery prerequisites, and its scope.

## Physical Linux qualification

On 2 October 2026, the complete finite physical matrix passed. Both original
dedicated pairs were restored and their real TLS and advancing follower status
checked before guard disarm. Separate read-only checks passed integrity,
every event-row MAC and public delivery replay on both encrypted hub journals.
Those reads preserved database and key hashes; ordinary SQLite reads were
refused, with zero quarantined or corrupt event rows.

The qualification uses two physical Ubuntu 24.04 x86-64 machines with Python
3.12 and OpenSSL 3.0.13. It exercises a Tailscale SSH tunnel route and a direct
local-network route with separate authenticated hub identities, signed session
registration, pinned TLS, mutual TLS for peer traffic, and encrypted hub
journals. The tunnel route carries real traffic between the two machines; it
is distinct from the direct LAN route.

| Input | Qualified object |
| --- | --- |
| Core | Published `synapse-channel==0.99.37` wheel; SHA-256 `33ea2da42367af314198e6dac6949a6df747a75b1d44581261a9743dab7529a1`. |
| Fleet | Unsigned CI `synapse-channel-fleet==0.8.1` wheel from source `acc3553a24e031dcbc3d89b1931a269e560fc859`; SHA-256 `034da0669e9730dee2340a7598231058d223a089d9a591fae17aae44287dc675`. |
| At-rest driver | `sqlcipher3-binary==0.6.0`, native SQLCipher 4.12.0; CPython 3.12 manylinux x86-64 wheel SHA-256 `c8a7076a18b4f6fc9b580b0f24aa526d6a47605b1e3e6491ee3e9f2977940d8e`; database key supplied from first creation. |
| Old-peer check | Actual published Core `0.99.27` in an isolated environment with its own journal. |

Fleet's CI wheel includes the configured-leaf partial-chain TLS correction.
This finite qualification does not create a signed Fleet release or qualify
unrelated source revisions.

## Exercised behavior

| Case | Required observation |
| --- | --- |
| Bidirectional CHAT | Remote authenticated session discovery, accepted origin forwarding receipt, and actual returned CHAT on the tunnel and direct LAN routes. |
| Delivery lifecycle | Queued status, idempotent retry, conflicting request refusal, cancellation, unsupported mode and incarnation checks. |
| Receiving-session replacement | The previous queued request becomes superseded when its receiving session is replaced. |
| Cold expiry | The same encrypted receiving journal survives a stopped hub and restart after the request deadline; the request expires without boundary or ACK. A real five-second observation and the rest of the window contain zero expired delivery offers. |
| Receiver feedback | An emulated receiver records the actual socket offer and sends correlated boundary and explicit ACK frames, confirmed by durable hub status. |
| Forward deduplication | Repeated identical forwarding delivers once; conflicting reuse is refused. |
| Peer outage and origin restart | A durable deferred forward survives origin-hub restart and delivers exactly once after peer recovery. |
| Forward TTL | The actual 45-second deadline expires while the peer is unavailable; no late recipient CHAT arrives after recovery. |
| Old-peer refusal | The actual old peer refuses the unsupported forwarded-message type; no journal downgrade occurs. |
| Follower recovery | Both followers produce fresh, caught-up, error-free observations after recovery and on direct LAN. |
| Restoration and integrity | Both original dedicated pairs return, with advancing healthy observations and real pinned TLS reads before guard disarm. Independent encrypted journal reads pass integrity, every event-row MAC and delivery replay, with unchanged database and key hashes. |

Boundary delivery and explicit recipient ACK describe transport observations.
The receiver is emulated: no model task runs, and neither an accepted forward
nor an ACK proves task completion or compute authorization.

## Network and recovery prerequisites

A reachable SSH connection does not prove that the hub listener accepts peer
traffic. Check the direct hub port in both directions. On a host with an
inbound firewall, allow only the intended peer source, destination address,
interface and TCP port. Keep TLS pinning, hostname checks, mutual TLS and
signed identities enabled. Tests that add a temporary firewall rule must arm
an independent cleanup timer before insertion and verify exact original rules
after the window; preserve unrelated rules and the default policy.

Core refuses an off-loopback listener backed by a plaintext hub database.
Provision SQLCipher and a database key before first creation, as described in
[the host prerequisites](fleet-configuration.md#hub-host-prerequisites).
For a retained plaintext journal, use Core's explicit stopped migration with a
backup. Reopening that journal with a key is not a migration.

Record operating-system, Python and OpenSSL versions, wheel digests, profile
digests, test times and the signed licence validity. Keep authentication
material and database keys in protected operator storage. Record actual socket
frames with tokens redacted, correlate request IDs with retained journal rows,
and verify database integrity, row MACs and delivery replay after restoration.
Repeat the complete matrix after a failed run; retain the failed evidence.

Before either dedicated pair stops, arm independent bounded restoration guards
on both machines. Keep the licence valid for two hubs throughout the window,
freeze input hashes, retain failed runs and their keys, and stop and join all
owned processes. Verify both restored pairs before disarming the guards.

## Scope and operational status

This is a finite two-host Linux campaign. It does not establish a 24-hour soak,
three-hub federation, 100 simultaneous terminals, production adoption or
physical Windows behavior. Hosted Windows CI is a separate result; native
Windows still needs its own physical qualification.

A control interface should show current daemon identity, status age, peer
failures, catch-up cursor and forwarding backlog alongside licence validity,
transport state and delivery stages. Keep source qualification, signed release
status, accepted forwarding, recipient ACK and task completion separate. A
stale mirror or healthy SSH connection cannot authorize a task. See
[deployment diagnosis](public-api.md#deployment-diagnosis) for Fleet's health
contract.
