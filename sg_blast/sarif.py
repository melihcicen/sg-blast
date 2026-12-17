"""SARIF 2.1.0 output so findings show up in GitHub code scanning."""

from .graph import ExposurePath

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(findings: list[ExposurePath], artifact: str, version: str = "0.1.0") -> dict:
    results = []
    for f in findings:
        chain = " -> ".join([f.hops[0]["from"], *(h["to"] for h in f.hops)]) if f.hops else f.target_sg
        results.append(
            {
                "ruleId": "sg-exposure-path",
                # one hop means the port is open to the entry CIDR itself
                "level": "error" if f.depth <= 1 else "warning",
                "message": {"text": f"Port {f.sensitive_port} on {f.target_sg} ({f.target_name}) is reachable: {chain}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact}}}],
                "partialFingerprints": {"path/v1": f"{f.target_sg}:{f.sensitive_port}"},
            }
        )
    driver = {
        "name": "sg-blast",
        "version": version,
        "rules": [
            {
                "id": "sg-exposure-path",
                "shortDescription": {"text": "Sensitive port reachable through a security group chain"},
            }
        ],
    }
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
