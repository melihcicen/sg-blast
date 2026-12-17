"""CLI entrypoint for sg-blast."""

import argparse
import json
import sys
from pathlib import Path
from .graph import find_exposure_paths, find_unrestricted_egress, render_mermaid
from .parser import load_target
from .sarif import to_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze multi-hop AWS Security Group exposure paths.")
    parser.add_argument("target", help="Path to Terraform directory, .tf file, or AWS CLI security-groups JSON")
    parser.add_argument("--entry", default="0.0.0.0/0", help="Entry CIDR to trace from (default: 0.0.0.0/0)")
    parser.add_argument(
        "--sensitive-ports",
        default="22,3389,5432,3306,6379,27017",
        help="Comma-separated sensitive destination ports",
    )
    parser.add_argument("--max-depth", type=int, default=6, help="Maximum hop count to traverse (default: 6)")
    parser.add_argument("--egress", action="store_true", help="Audit unrestricted outbound egress instead of ingress")
    parser.add_argument("--format", choices=["text", "json", "mermaid", "sarif"], default="text", help="Output format")
    parser.add_argument("--json", action="store_true", help="Alias for --format json")
    args = parser.parse_args(argv)

    fmt = "json" if args.json else args.format
    groups = load_target(Path(args.target))

    if args.egress:
        egress_hits = find_unrestricted_egress(groups)
        if fmt == "json":
            print(json.dumps({"groups_scanned": len(groups), "unrestricted_egress": egress_hits}, indent=2))
        else:
            print(f"Scanned {len(groups)} security group(s) for unrestricted egress")
            for hit in egress_hits:
                print(f"! {hit['sg_id']} ({hit['name']}): protocol=-1 -> {hit['cidrs']}")
        return 1 if egress_hits else 0

    ports = {int(p.strip()) for p in args.sensitive_ports.split(",") if p.strip().isdigit()}
    findings = find_exposure_paths(groups, entry_cidr=args.entry, sensitive_ports=ports, max_depth=args.max_depth)

    if fmt == "json":
        payload = {
            "entry": args.entry,
            "groups_scanned": len(groups),
            "findings": [
                {
                    "target_sg": f.target_sg,
                    "target_name": f.target_name,
                    "sensitive_port": f.sensitive_port,
                    "depth": f.depth,
                    "hops": f.hops,
                }
                for f in findings
            ],
        }
        print(json.dumps(payload, indent=2))
    elif fmt == "sarif":
        print(json.dumps(to_sarif(findings, args.target), indent=2))
    elif fmt == "mermaid":
        print(render_mermaid(findings))
    else:
        print(f"Scanned {len(groups)} security group(s) from entry {args.entry}")
        if not findings:
            print("No transitive paths reach configured sensitive ports.")
        else:
            for f in findings:
                chain = " -> ".join(f"{h['from']} --[{h['ports']}]--> {h['to']}" for h in f.hops)
                print(f"[hop={f.depth}] port {f.sensitive_port} exposed at {f.target_sg} ({f.target_name}): {chain}")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
