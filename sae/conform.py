"""Report a repository-evidence assessment against the AIS control catalog."""

from pathlib import Path

import re

import yaml

from .store import ROOT

SAE = {
    "AIS-01": (True, "Synthetic identifiers removed at the prompt boundary", "sae/enrich.py", "tests/red_team/test_injection.py"),
    "AIS-02": (False, "Synthetic-only generator and egress guard. No approved FTI model boundary", "sae/store.py", "sae/backends.py"),
    "AIS-03": (True, "Delimited evidence plus deterministic priority floor", "sae/enrich.py", "tests/red_team/test_injection.py"),
    "AIS-04": (True, "Provider schema, Pydantic validation and rule-priority fallback", "sae/backends.py", "sae/enrich.py", "tests/red_team/test_injection.py"),
    "AIS-05": (True, "Human-operated CLI records a decision. Model has no action interface", "sae/review.py", "sae/backends.py"),
    "AIS-06": (True, "Model has no tools. Enrichment opens the synthetic database read-only", "sae/__main__.py", "sae/backends.py"),
    "AIS-07": (True, "Hash chain covers recommendation, fallback, and review. Independent head supports truncation checks", "sae/audit.py", "tests/test_pipeline.py"),
    "AIS-08": (True, "Truth-labeled evaluation and scheduled replay in CI", "results/results.md", ".github/workflows/ci.yml"),
    "AIS-10": (True, "Injection, privacy, and malformed-output exercises", "tests/red_team/test_injection.py"),
}
GATEWAY = {
    "AIS-01": (False, "Pattern redaction exists. Taxpayer minimization and an FTI-specific policy are absent", "src/security/middleware.py", "docs/THREAT_MODEL.md"),
    "AIS-02": (False, "Optional Anthropic backend. No approved FTI boundary is documented", "src/agent/agent_runner.py"),
    "AIS-03": (True, "Untrusted output fencing backed by independent gateway checks", "src/gateway/secure_gateway.py", "tests/red_team/test_exploits.py"),
    "AIS-04": (False, "Tool input schemas and authorization checks exist. No validated recommendation schema with deterministic priority fallback", "src/agent/agent_runner.py", "src/gateway/secure_gateway.py"),
    "AIS-05": (False, "Scoped gateway tool decisions occur automatically. No human approval workflow is documented", "src/gateway/secure_gateway.py", "src/agent/agent_runner.py"),
    "AIS-06": (True, "Verified session identity and deny-by-default tool scopes", "src/security/middleware.py", "src/gateway/secure_gateway.py"),
    "AIS-07": (False, "Structured allow/block audit lines without tamper-evident protection or analyst decisions", "src/security/audit.py", "tests/test_audit_log.py"),
    "AIS-08": (False, "Service-level and decision correctness evaluation exists. No scheduled detection-fidelity measure was found", "docs/SLO.md", ".github/workflows/security-ci.yml"),
    "AIS-09": (False, "STRIDE threat model and residual risks documented. No deployment risk acceptance evidence", "docs/THREAT_MODEL.md"),
    "AIS-10": (True, "Offline red-team exercises include compromised model behavior", "tests/red_team/test_exploits.py", "README.md"),
    "AIS-11": (False, "Dependency audit in CI. No documented model or vendor review", ".github/workflows/security-ci.yml", "pyproject.toml"),
    "AIS-12": (False, "Error-budget policy exists. No AI incident-response playbook was found", "docs/SLO.md"),
    "AIS-13": (False, "Technical documentation exists. No staff training evidence was found", "README.md", "GLOSSARY.md"),
}
DOCS = {
    "AIS-09": ("docs/risk-assessment", r"\brisk\b", "Risk assessment drafted. Required privacy assessments and approval remain open"),
    "AIS-11": ("docs/research", r"\b(vendor|supply chain|due diligence)\b", "Options and threats documented. A selected deployment and supplier acceptance remain open"),
    "AIS-12": ("docs/standard", r"\b(incident response|escalation|playbook)\b", "Standard specifies the response requirements. An operational playbook and tabletop record remain open"),
    "AIS-13": ("docs/briefing", r"\b(training|briefing|analyst)\b", "Staff briefing found. Training completion remains open"),
}


def implementation(root: Path, evidence: tuple) -> tuple[str, str]:
    sufficient, reason, *paths = evidence
    missing = [path for path in paths if not (root / path).is_file()]
    if missing:
        return "Not met", "Missing evidence: " + ", ".join(f"`{path}`" for path in missing)
    refs = ", ".join(f"`{path}`" for path in paths)
    return ("Met" if sufficient else "Not met"), f"{reason}. {refs}"


def document(control: str) -> tuple[str, str]:
    directory, pattern, finding = DOCS[control]
    sources = [
        path.relative_to(ROOT).as_posix()
        for path in sorted((ROOT / directory).glob("**/*"))
        if path.suffix.lower() in {".md", ".txt"} and path.is_file()
        and re.search(pattern, path.read_text(errors="replace"), re.I)
    ]
    if not sources:
        return "Pending", f"Not met in this assessment. Awaiting evidence in `{directory}/`"
    refs = ", ".join(f"`{path}`" for path in sources)
    return "Pending", f"{finding}. {refs}"


def conform(gateway: Path, output: Path) -> dict:
    controls = yaml.safe_load((ROOT / "standard" / "controls.yaml").read_text())["controls"]
    totals = {"sae_met": 0, "gateway_met": 0, "sae_pending": 0, "controls": len(controls)}
    lines = [
        "# AI security control conformance", "",
        "Repository evidence assessment for the synthetic pipeline and the MCP Guardrail Gateway. "
        "Pending evidence and pending owner review count as unmet. Gateway paths are relative to "
        "the gateway repository. A Met rating covers the demonstrated repository behavior.", "",
        "| Control | State Tax Agency pipeline | MCP Guardrail Gateway |",
        "| --- | --- | --- |",
    ]
    for control in controls:
        identifier = control["id"]
        state, evidence = (document(identifier) if identifier in DOCS
                           else implementation(ROOT, SAE[identifier]))
        other, other_evidence = implementation(gateway, GATEWAY[identifier])
        totals["sae_met"] += state == "Met"
        totals["sae_pending"] += state == "Pending"
        totals["gateway_met"] += other == "Met"
        lines.append(f"| {identifier} {control['title']} | **{state}**. {evidence} "
                     f"| **{other}**. {other_evidence} |")
    lines += ["", f"- State Tax Agency pipeline: {totals['sae_met']}/{totals['controls']} met, "
              f"{totals['sae_pending']} pending.",
              f"- MCP Guardrail Gateway: {totals['gateway_met']}/{totals['controls']} met.", ""]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    return totals
