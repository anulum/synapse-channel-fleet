**The security advisory format is fixed.** `SECURITY.md` now says what every
Fleet security advisory carries: the CVSS v4.0 vector with the base and, where
exploitation is known, the threat-adjusted score; an SSVC decision on CISA's
tree with its four decision points; and the affected and fixed versions as
ranges of `pkg:github/anulum/synapse-channel-fleet`, the component the release
SBOM, VEX and lifecycle documents name. The fixing release carries the
advisory as a CSAF document beside its VEX; CSAF 2.0 holds the CVSS v4.0 vector
and the SSVC decision in its notes until CSAF 2.1, which has fields for both,
is an OASIS Standard.
