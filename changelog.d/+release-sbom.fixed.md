**The release SBOM describes what a release installs.** It was generated from
the test lock, so it listed the test and lint tools (bandit, build, mypy and
others) as if Fleet shipped them, and it had no root component. The release
workflow now installs the wheel into an environment without pip against
`.github/requirements/requirements-runtime.txt`, a new hash lock of the
package's runtime dependencies at the test lock's versions, which the
security audit checks with pip-audit like every lock. `cyclonedx-py
environment` describes that environment with Fleet as the root, and
`tools/finish_release_sbom.py` names the root
`pkg:github/anulum/synapse-channel-fleet@v<version>`, adds the repository as
its VCS reference, and refuses an SBOM whose root is not the release or whose
components lack their own `pkg:pypi` package URLs. The smoke test runs in the
same environment, so it proves the runtime lock is enough.
