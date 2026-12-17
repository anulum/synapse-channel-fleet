**Changelog news fragments with towncrier.** Unreleased changes are now news
fragments in `changelog.d/`, one file per change named `+<slug>.<type>.md`
with one of the Keep a Changelog types, and towncrier 26.9.0, added to the
tools lock, writes them into this file at a release under the start marker,
through `changelog.d/template.md.j2`, in the style of the earlier sections.
`tools/check_changelog_fragments.py` checks every fragment's name and text and
the start marker as a commit hook and in the `checks` job, and with
`--release` that a release has built them; `sbom.yml` renders them on every
push and runs the release check for a tag. `tools/check_api_breaks.py` also
reads `changed` and `removed` fragments as declarations of a public API
break, and refuses a fragment that is not UTF-8. The `assurance` group's
virtualenv pin now matches the 21.17.5 the tools lock already held.
