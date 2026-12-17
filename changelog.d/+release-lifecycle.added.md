**Every release carries a lifecycle document (ECMA-428).** `cle.json`, in the
Common Lifecycle Enumeration 1.0.0, states the support policy of `SECURITY.md`
for machines: a `released` event for the version and, from the same moment,
`endOfSupport` for every earlier version under the `current-release` support
definition. `tools/build_release_cle.py` writes it from the version, the
release tags reachable from the commit and the commit's time; the release
workflow validates it against the CLE 1.0.0 schema, downloaded and checked
against its pinned SHA-256, and covers it with `SHA256SUMS` and the SLSA
provenance like every release file.
