"""Parsers for AWS Security Group definitions (EC2 JSON & Terraform HCL)."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Rule:
    from_port: int
    to_port: int
    protocol: str
    cidrs: list[str] = field(default_factory=list)
    source_sgs: list[str] = field(default_factory=list)


@dataclass
class SecurityGroup:
    sg_id: str
    name: str
    ingress: list[Rule] = field(default_factory=list)
    egress: list[Rule] = field(default_factory=list)


def _extract_braced_blocks(text: str, header_re: str) -> list[tuple[re.Match, str]]:
    """Extract balanced `{ ... }` bodies starting after `header_re` matches."""
    results = []
    for match in re.finditer(header_re, text):
        start = text.find("{", match.end() - 1)
        if start == -1:
            continue
        depth = 0
        pos = start
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    results.append((match, text[start + 1 : pos]))
                    break
            pos += 1
    return results


def _parse_str_list(block: str, key: str) -> list[str]:
    m = re.search(rf"{key}\s*=\s*\[([^\]]*)\]", block, flags=re.S)
    if not m:
        return []
    inner = m.group(1)
    # Match quoted CIDRs/IDs or Terraform SG references like aws_security_group.alb.id
    quoted = re.findall(r'"([^"]+)"', inner)
    refs = re.findall(r"aws_security_group\.([A-Za-z0-9_-]+)\.id", inner)
    return quoted + refs


def _parse_int(block: str, key: str, default: int = -1) -> int:
    m = re.search(rf"\b{key}\s*=\s*(-?\d+)", block)
    return int(m.group(1)) if m else default


def _parse_str(block: str, key: str, default: str = "-1") -> str:
    m = re.search(rf'\b{key}\s*=\s*"([^"]+)"', block)
    return m.group(1) if m else default


def parse_terraform_text(text: str) -> list[SecurityGroup]:
    """Parse `aws_security_group` resources from a Terraform source string."""
    groups = []
    header = r'resource\s+"aws_security_group"\s+"([A-Za-z0-9_-]+)"\s*\{'
    for match, body in _extract_braced_blocks(text, header):
        res_name = match.group(1)
        name_val = _parse_str(body, "name", res_name)
        sg = SecurityGroup(sg_id=res_name, name=name_val)

        for _, rule_body in _extract_braced_blocks(body, r"\bingress\s*\{"):
            sg.ingress.append(
                Rule(
                    from_port=_parse_int(rule_body, "from_port", 0),
                    to_port=_parse_int(rule_body, "to_port", 65535),
                    protocol=_parse_str(rule_body, "protocol", "-1"),
                    cidrs=_parse_str_list(rule_body, "cidr_blocks") + _parse_str_list(rule_body, "ipv6_cidr_blocks"),
                    source_sgs=_parse_str_list(rule_body, "security_groups"),
                )
            )
        for _, rule_body in _extract_braced_blocks(body, r"\begress\s*\{"):
            sg.egress.append(
                Rule(
                    from_port=_parse_int(rule_body, "from_port", 0),
                    to_port=_parse_int(rule_body, "to_port", 65535),
                    protocol=_parse_str(rule_body, "protocol", "-1"),
                    cidrs=_parse_str_list(rule_body, "cidr_blocks") + _parse_str_list(rule_body, "ipv6_cidr_blocks"),
                    source_sgs=_parse_str_list(rule_body, "security_groups"),
                )
            )
        groups.append(sg)
    return groups


def _parse_aws_permissions(perms: list[dict]) -> list[Rule]:
    rules = []
    for p in perms:
        proto = str(p.get("IpProtocol", "-1"))
        from_port = int(p.get("FromPort", 0 if proto == "-1" else -1))
        to_port = int(p.get("ToPort", 65535 if proto == "-1" else -1))
        cidrs = [r["CidrIp"] for r in p.get("IpRanges", []) if "CidrIp" in r]
        cidrs += [r["CidrIpv6"] for r in p.get("Ipv6IpRanges", []) if "CidrIpv6" in r]
        sgs = [pair["GroupId"] for pair in p.get("UserIdGroupPairs", []) if "GroupId" in pair]
        rules.append(Rule(from_port=from_port, to_port=to_port, protocol=proto, cidrs=cidrs, source_sgs=sgs))
    return rules


def parse_aws_json(raw_json: str) -> list[SecurityGroup]:
    """Parse output of `aws ec2 describe-security-groups`."""
    payload = json.loads(raw_json)
    items = payload.get("SecurityGroups", payload if isinstance(payload, list) else [])
    groups = []
    for item in items:
        sg_id = item.get("GroupId", item.get("GroupName", "unknown"))
        sg_name = item.get("GroupName", sg_id)
        groups.append(
            SecurityGroup(
                sg_id=sg_id,
                name=sg_name,
                ingress=_parse_aws_permissions(item.get("IpPermissions", [])),
                egress=_parse_aws_permissions(item.get("IpPermissionsEgress", [])),
            )
        )
    return groups


def load_target(target: Path) -> list[SecurityGroup]:
    """Load security groups from a `.json` file, `.tf` file, or Terraform directory."""
    if target.is_file():
        text = target.read_text(encoding="utf-8")
        if target.suffix == ".json":
            return parse_aws_json(text)
        return parse_terraform_text(text)

    if target.is_dir():
        groups = []
        for tf_file in sorted(target.glob("*.tf")):
            groups.extend(parse_terraform_text(tf_file.read_text(encoding="utf-8")))
        return groups

    raise FileNotFoundError(f"target not found: {target}")
