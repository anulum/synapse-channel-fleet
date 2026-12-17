**Every release carries a CycloneDX VEX document.** `vex.cdx.json` sits
beside `sbom.cdx.json` in the release, covered by `SHA256SUMS` and the SLSA
provenance. The release workflow audits the runtime lock with pip-audit, and
`tools/build_release_vex.py` states every reported vulnerability of a shipped
component with its reviewed analysis from `security/vex-analyses.json`, its
aliases and a BOM-Link to the component in the SBOM, which now has a serial
number derived from the release. A vulnerability without exactly one analysis,
an analysis in a state a release may not ship with, a stale analysis, or an
audit that does not cover exactly the SBOM's components stops the release;
both documents are validated against the CycloneDX 1.6 schema. `SECURITY.md`
explains how to read the document.
