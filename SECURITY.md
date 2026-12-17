# Security policy

This project is an educational example, not a production service. Please do not
include real credentials or sensitive data in issues, pull requests, or logs.

## Reporting a vulnerability

Use GitHub's private security advisory process for a suspected vulnerability.
If that is unavailable, contact the repository owner privately through GitHub.
Do not disclose exploitable details publicly until a fix or mitigation is available.

## Security gates

- The static analysis gate blocks a Bandit finding whose severity and confidence
  are both `MEDIUM` or higher, and blocks unconditionally any finding whose
  severity label the gate cannot interpret. Lower findings are reported for
  manual triage.
- pip-audit blocks any installed package version that has a known advisory, and
  reports `UNAVAILABLE` if a package could not be audited at all. pip-audit
  publishes no severity rating, so the gate does not invent one; the fix is to
  upgrade the package.
- Gitleaks blocks every match in the scanned Git history. Uncommitted files
  are not part of this scan. Values are redacted, so a detected secret is never written to a log, an
  artifact, or the job summary. A fake credential used for a negative test is
  generated in a temporary directory and is never committed.
- zizmor blocks a workflow finding whose severity is `MEDIUM` or higher,
  regardless of confidence. The workflow is attack surface and the review cost
  is low, so this is stricter than the static analysis rule.
- A control that cannot run exits with code 2 and fails the build. An unavailable
  scanner is never reported as a pass.
- No finding is suppressed without a written justification. `.gitleaks.toml`
  currently defines no allowlist entries.
- CodeQL findings are reported to GitHub code scanning rather than through the
  gate. They are reviewed there; a genuine high-severity result should be fixed
  before release, not dismissed.
- Ambiguous findings require manual investigation. Deleting a secret from the
  latest commit does not remove it from Git history; rotate a real credential and
  rewrite history only through an agreed repository-maintenance process.

Passing these checks does not prove that the application is secure.

## Triage and merge controls

The repository maintainer owns triage. Revoke a suspected live credential
immediately and investigate privately. Triage other blocking findings or an
unavailable control within one working day; fix and rerun before merging.
Review informational findings within seven days. For a justified false
positive record the rule, narrow scope, owner, evidence and expiry date in a
reviewed PR. Recheck at expiry; no blanket or indefinite exceptions.

After the workflows have run, configure a `main` ruleset requiring pull
requests, review of policy/workflow changes and successful `security` and
`Analyze Python` checks. Select the checks from actual runs. Requiring a
successful CodeQL job is not the same as blocking on open code-scanning
alerts; configure that rule separately. Verify the rules with a non-passing
PR before relying on them.
