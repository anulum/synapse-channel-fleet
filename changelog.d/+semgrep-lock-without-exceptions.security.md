**The six dependency-advisory exceptions for the CI Semgrep lock are gone.** Semgrep
still asks for versions of mcp and wcmatch with published advisories. Its lock now
carries the repaired versions, and pip-audit and OSV-Scanner read that lock like every
other. Fleet itself never used these versions.
