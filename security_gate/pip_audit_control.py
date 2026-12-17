"""Dependency vulnerability scanning control, backed by pip-audit."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence

from security_gate.models import ControlResult, ControlStatus, Finding, Severity
from security_gate.policy import is_blocking_dependency_finding

CONTROL_NAME = "dependencies"

#: pip-audit exit codes. Anything else means pip-audit itself failed to run.
_PIP_AUDIT_EXIT_CLEAN = 0
_PIP_AUDIT_EXIT_VULNERABLE = 1


def parse_report(payload: dict) -> list[Finding]:
    """Convert a pip-audit JSON report into normalised findings.

    pip-audit does not emit a severity rating, so severity and confidence are
    recorded as UNKNOWN rather than being invented. The dependency policy does
    not depend on a severity label.
    """
    findings: list[Finding] = []
    for dependency in payload.get("dependencies", []):
        name = dependency.get("name", "?")
        version = dependency.get("version", "?")
        for vulnerability in dependency.get("vulns", []):
            fix_versions = vulnerability.get("fix_versions") or []
            remediation = f"fixed in {', '.join(fix_versions)}" if fix_versions else "no fix available"
            aliases = ", ".join(vulnerability.get("aliases") or []) or "no aliases"
            findings.append(
                Finding(
                    control=CONTROL_NAME,
                    identifier=str(vulnerability.get("id", "unknown")),
                    severity=Severity.UNKNOWN,
                    confidence=Severity.UNKNOWN,
                    location=f"{name}=={version}",
                    description=f"{remediation} ({aliases})",
                )
            )
    return findings


def _valid_dependency(dep: object) -> bool:
    if not isinstance(dep, dict) or not isinstance(dep.get("name"), str):
        return False
    if "skip_reason" in dep:
        return True  # Handled separately as an incomplete audit.
    if not isinstance(dep.get("version"), str) or not isinstance(dep.get("vulns"), list):
        return False
    for advisory in dep["vulns"]:
        if not isinstance(advisory, dict) or not isinstance(advisory.get("id"), str):
            return False
        for key in ("aliases", "fix_versions"):
            values = advisory.get(key, [])
            if not isinstance(values, list) or not all(isinstance(s, str) for s in values):
                return False
    return True


def evaluate_report(payload: dict) -> ControlResult:
    """Apply the dependency policy to a parsed pip-audit report."""
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail="pip-audit returned a report without a dependency list.",
        )

    # A dependency carrying skip_reason was never audited: pip-audit could not
    # resolve it against the advisory database. It still exits 0, so nothing
    # else catches this. A package that was not scanned has not been proven
    # clean, and reporting it as clean is the false-green this gate exists to
    # prevent.
    if not payload["dependencies"] or not all(map(_valid_dependency, payload["dependencies"])):
        return ControlResult(CONTROL_NAME, ControlStatus.UNAVAILABLE, "Empty or incomplete dependency audit.")
    skipped = [
        f"{dependency.get('name', '?')} ({dependency['skip_reason']})"
        for dependency in payload["dependencies"]
        if "skip_reason" in dependency
    ]
    if skipped:
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail=f"pip-audit could not audit {len(skipped)} package(s): {'; '.join(skipped)}.",
        )

    findings = parse_report(payload)
    blocking = [finding for finding in findings if is_blocking_dependency_finding(finding)]
    scanned = len(payload["dependencies"])
    if blocking:
        affected = {finding.location for finding in blocking}
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.FAILED,
            detail=(
                f"{len(blocking)} known vulnerability(ies) in {len(affected)} of "
                f"{scanned} scanned package(s)."
            ),
            findings=findings,
            blocking_findings=blocking,
        )
    return ControlResult(
        name=CONTROL_NAME,
        status=ControlStatus.PASSED,
        detail=f"No known vulnerabilities in {scanned} scanned package(s).",
        findings=findings,
    )


def scan(extra_args: Sequence[str] = ()) -> ControlResult:
    """Audit the installed environment and evaluate the result.

    The installed environment is audited rather than the requirements files,
    because the requirements files list only direct dependencies while the
    resolved environment is what actually runs.
    """
    command = [
        sys.executable,
        "-m",
        "pip_audit",
        "--format",
        "json",
        "--progress-spinner",
        "off",
        *extra_args,
    ]
    try:
        completed = subprocess.run(  # noqa: S603 - fixed command, no shell, no user input
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
            check=False,
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as error:
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail=f"pip-audit could not be executed: {error}",
        )

    if completed.returncode not in (_PIP_AUDIT_EXIT_CLEAN, _PIP_AUDIT_EXIT_VULNERABLE):
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail=(
                f"pip-audit exited with unexpected code {completed.returncode}: "
                f"{completed.stderr.strip()[:300]}"
            ),
        )

    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail=(
                "pip-audit produced no parsable JSON report, which usually means the "
                f"vulnerability service was unreachable: {completed.stderr.strip()[:300]}"
            ),
        )

    result = evaluate_report(payload)
    # pip-audit reports a non-zero exit only when it found vulnerabilities. A
    # non-zero exit with no parsed findings therefore means the audit failed for
    # some other reason and must not be interpreted as a clean scan.
    if result.status is not ControlStatus.UNAVAILABLE and completed.returncode != int(bool(result.findings)):
        return ControlResult(
            name=CONTROL_NAME,
            status=ControlStatus.UNAVAILABLE,
            detail="pip-audit exit/report mismatch.",
        )
    return result
