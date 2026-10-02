<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Offline Fleet licence verification

Fleet verifies a named-licensee licence locally before a configured daemon or
claim-forward process can use peer credentials or open a peer connection. The
check has no network client, account lookup, telemetry, or phone-home fallback.

`config validate`, `sync run --config`, and `forward claim --config` read the
same signed document and public-key trust store. A missing, unsafe, malformed,
untrusted, revoked, not-yet-valid, expired, wrong-product, or undersized grant
exits with code 2. Diagnostics describe the failed contract without printing
the licensee identifier or signed document.

## Runtime configuration

Version-2 Fleet configuration requires two root fields:

```json
{
  "licence_file": "credential:peer_fleet.licence.json",
  "licence_trust_store": "/etc/synapse-fleet/licence-trust.json"
}
```

The licence file may use a direct path or a `credential:NAME` reference. Both
inputs must be regular files and are bounded to 256 KiB.

On POSIX, the licensee-specific licence file requires exact mode `0400` or
`0600`. The public-key trust store must be owner-readable and not group- or
world-writable. Both files must be owned by root or the running service user;
the final symlink is refused.

On native Windows, both files require ownership by the running service user
and an owner-only NT DACL. SYSTEM and Administrators entries are permitted by
Core's existing custody policy. A public-key trust store that grants access to
other ordinary users is refused on Windows. POSIX mode bits do not establish
this policy on NTFS. Fleet uses its portable input reader, which refuses leaf
and parent reparse traversal, holds the same read-only handle for content with
write/delete sharing withheld, and checks the DACL before and after the read.

Prepare the two DACLs while running as the account that will run Fleet:

```powershell
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$paths = @(
    'C:\ProgramData\SynapseFleet\fleet.licence.json',
    'C:\ProgramData\SynapseFleet\licence-trust.json'
)
foreach ($path in $paths) {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sid, 'FullControl', 'Allow'
    )
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $path -AclObject $acl
}
synapse-fleet config validate 'C:\ProgramData\SynapseFleet\fleet.json'
```

The validation command checks the signed scope without starting a daemon or
connecting to a peer. Unsafe files exit with code 2; the signature, revocation,
time and hub-count checks remain mandatory on both platforms.

Passing licence validation does not establish native Windows journal support.
The current journal and claim-forward metrics writers require POSIX locks and
refuse unsupported platforms before creating state. Operator help and offline
configuration validation remain available without that locking backend.

## Signed licence schema

The document is strict JSON: duplicate, missing, and unknown fields fail. No
string, boolean, float, or integer coercion occurs.

```json
{
  "version": 1,
  "product": "synapse-channel-fleet",
  "licence_id": "lic-opaque-id",
  "licensee_id": "customer-opaque-id",
  "tier": "team",
  "issued_at": 1783660000,
  "not_before": 1783660000,
  "expires_at": 1815196000,
  "hub_limit": 5,
  "signature": {
    "version": 1,
    "algorithm": "ed25519",
    "key_id": "sha256:<64 lowercase hexadecimal digits>",
    "value": "<base64 raw 64-byte Ed25519 signature>"
  }
}
```

`expires_at` may be `null` only when the issued agreement grants perpetual use.
Time values are non-negative integer UNIX seconds. `not_before` cannot precede
`issued_at`; a finite expiry must be later than `not_before`. Verification
tolerates at most 300 seconds of issuer/runtime clock skew.

### Clock discipline

The 300-second bound is a narrow validation tolerance, not an offline grace
period, renewal extension, or permission to run with an unsynchronised clock.
Both the issuing system and every Fleet host must maintain UTC wall time
through NTP or an equivalent managed time service and alert when
synchronisation is lost.

On the supplied Linux deployment, confirm the host reports synchronised before
installing or renewing a licence:

```bash
timedatectl show --property=NTPSynchronized --value
```

The expected value is `yes`. If it is not, restore the host's time service and
revalidate the staged licence; do not widen the tolerance, edit signed times, or
move the system clock to bypass a refusal. `synapse-fleet doctor
--max-clock-skew` measures hub-to-hub transport skew and is a useful additional
signal, but it does not prove the licence issuer's clock or replace host NTP
monitoring.

The required hub count is computed, not supplied by the operator: one local hub
plus every configured peer. It must not exceed the signed `hub_limit`. Accepted
tiers are `team` and `enterprise`; issuance decides the scope, while the runtime
only enforces the signed result.

## Signature bytes

The signature covers every licence field and the signature metadata, excluding
only `signature.value`:

1. replace `signature` with the exact object containing `version`, `algorithm`,
   and `key_id`;
2. encode the complete document as UTF-8 JSON with keys sorted, no whitespace,
   `ensure_ascii=false`, and non-finite values forbidden;
3. prefix the bytes with `SYNAPSE-FLEET-LICENCE`, a zero byte, `v1`, and a zero
   byte;
4. sign the result with Ed25519 and standard-base64 encode the raw 64-byte
   signature.

The `key_id` is `sha256:` followed by the SHA-256 hexadecimal digest of the raw
32-byte Ed25519 public key. Binding the id to key bytes prevents an operator
label from silently naming different material.

## Public-key trust and rotation

The trust store is also strict versioned JSON:

```json
{
  "version": 1,
  "keys": [
    {
      "key_id": "sha256:<public-key digest>",
      "algorithm": "ed25519",
      "public_key": "<base64 raw 32-byte public key>",
      "revoked": false
    }
  ]
}
```

For rotation, distribute a trust store containing old and new public keys,
issue new licences under the new key, then mark or remove the old key after all
active licences have moved. A key with `revoked: true` refuses its licences at
the next process start. Private issuance keys never belong in this repository,
the wheel, Fleet configuration, or the runtime trust store.

systemd snapshots `LoadCredential=` inputs at service start. Replace the source
licence atomically and restart the service after renewal or scope change. Run
`synapse-fleet config validate` with the staged credential directory before
the restart; a successful result proves local signature, scope, time, file-mode,
and hub-count admission without contacting ANULUM.
