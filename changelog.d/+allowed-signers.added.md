**The repository lists who may sign it.** `.github/allowed_signers` names the two
SSH keys that signed the release tags since `v0.12.0` and the commits since
2026-12-17, each with its time window. The release workflow now refuses a tag that
is unsigned, renamed or signed by a key that `main` does not list.
