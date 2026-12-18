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
    "AIS-07": (True, "Hash-chained allow, block, and error decisions with a verify command and truncation check against a trusted head. The gateway has no human decision step (see AIS-05)", "src/security/audit.py", "scripts/verify_audit.py", "tests/test_audit_log.py"),
    "AIS-08": (False, "Service-level and decision correctness evaluation exists. No scheduled detection-fidelity measure was found", "docs/SLO.md", ".github/workflows/security-ci.yml"),
    "AIS-09": (False, "STRIDE threat model and residual risks documented. No deployment risk acceptance evidence", "docs/THREAT_MODEL.md"),
    "AIS-10": (True, "Offline red-team exercises include compromised model behavior", "tests/red_team/test_exploits.py", "README.md"),
    "AIS-11": (False, "Dependency audit in CI. No documented model or vendor review", ".github/workflows/security-ci.yml", "pyproject.toml"),
    "AIS-12": (False, "Error-budget policy exists. No AI incident-response playbook was found", "docs/SLO.md"),
    "AIS-13": (False, "Technical documentation exists. No staff training evidence was found", "README.md", "GLOSSARY.md"),
}
GATEWAY_PLANS = {
    "AIS-01": ("Engineering fix", "Extend redaction, which already covers dashed SSNs, to other taxpayer identifiers such as ITINs and account numbers, and apply a data-classification policy before tool output reaches the model."),
    "AIS-02": ("Engineering fix", "Allowlist approved model endpoints in configuration and refuse the cloud backend when session data is classified as federal tax information."),
    "AIS-04": ("Not applicable to an agent gateway", "The gateway emits no recommendations. Tool arguments are already checked against input schemas and authorization."),
    "AIS-05": ("Engineering fix", "Route high-impact tools (write or delete) to a person for approval before execution and record the decision in the audit chain."),
    "AIS-08": ("Engineering fix", "Run the red-team decision-correctness suite on a schedule in CI as the gateway's equivalent of a fidelity measure."),
    "AIS-09": ("Organizational step", "Obtain system-owner risk acceptance on the SIMM 5305-F form, starting from `docs/THREAT_MODEL.md`."),
    "AIS-11": ("Organizational step", "Document model and vendor review beyond the CI dependency audit."),
    "AIS-12": ("Organizational step", "Create an AI incident-response playbook that uses the verified audit chain for forensics."),
    "AIS-13": ("Organizational step", "Train operators who configure scopes and read the audit log."),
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
        "The synthetic pipeline was built to the standard. The MCP Guardrail Gateway is an "
        "existing application built before the standard, assessed to identify gaps and plan "
        "remediation as a security team would assess an application it partners on. "
        "Pending evidence and pending owner review count as unmet. Gateway paths are relative to "
        "the gateway repository. A Met rating covers the demonstrated repository behavior.", "",
        "| Control | State Tax Agency pipeline | MCP Guardrail Gateway (existing application) |",
        "| --- | --- | --- |",
    ]
    gaps = []
    for control in controls:
        identifier = control["id"]
        state, evidence = (document(identifier) if identifier in DOCS
                           else implementation(ROOT, SAE[identifier]))
        other, other_evidence = implementation(gateway, GATEWAY[identifier])
        totals["sae_met"] += state == "Met"
        totals["sae_pending"] += state == "Pending"
        totals["gateway_met"] += other == "Met"
        if other != "Met":
            gaps.append(identifier)
        lines.append(f"| {identifier} {control['title']} | **{state}**. {evidence} "
                     f"| **{other}**. {other_evidence} |")
    lines += ["", "## Gateway remediation plan", "",
              "| Control | Gap type | Plan |", "| --- | --- | --- |"]
    gap_counts = {"Engineering fix": 0, "Organizational step": 0,
                  "Not applicable to an agent gateway": 0}
    for identifier in gaps:
        gap_type, plan = GATEWAY_PLANS.get(identifier, (
            "Engineering fix", "Restore the missing repository evidence and reassess the control."))
        gap_counts[gap_type] += 1
        lines.append(f"| {identifier} | {gap_type} | {plan} |")
    lines += ["", f"- State Tax Agency pipeline: {totals['sae_met']}/{totals['controls']} met, "
              f"{totals['sae_pending']} pending organizational steps.",
              f"- MCP Guardrail Gateway (existing application): "
              f"{totals['gateway_met']}/{totals['controls']} met, with "
              f"{gap_counts['Engineering fix']} engineering fixes, "
              f"{gap_counts['Organizational step']} organizational steps, and "
              f"{gap_counts['Not applicable to an agent gateway']} not applicable.", ""]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines))
    return totals
