**Hadolint lints every container build recipe.** The security audit
installs Hadolint 2.16.1 with the other pinned scanners, checked against its
SHA-256 before it is made executable, and `tools/run_hadolint.sh` lints every
tracked Dockerfile and Containerfile, in any directory and under any case, at
Hadolint's strictest threshold, `style`. Its JSON report and exit status are
kept as scan evidence and classified as clean, findings or did-not-run like
the other scanners, and the workflow contract requires the step. The
ClusterFuzzLite build image's Dockerfile, the only one tracked, has no
finding.
