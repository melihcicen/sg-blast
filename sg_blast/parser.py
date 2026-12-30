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
    # \b keeps "cidr_blocks" from matching inside "ipv6_cidr_blocks"
    m = re.search(rf"\b{key}\s*=\s*\[([^\]]*)\]", block, flags=re.S)
    if not m:
        return []
    inner = m.group(1)
    quoted = re.findall(r'"([^"]+)"', inner)
    refs = re.findall(r"aws_security_group\.([A-Za-z0-9_-]+)\.id", inner)
    return quoted + refs


def _parse_int(block: str, key: str, default: int = -1) -> int:
    m = re.search(rf"\b{key}\s*=\s*(-?\d+)", block)
    return int(m.group(1)) if m else default


def _parse_str(block: str, key: str, default: str = "-1") -> str:
    m = re.search(rf'\b{key}\s*=\s*"([^"]+)"', block)
    return m.group(1) if m else default


def _norm_proto(proto: str) -> str:
    """Terraform accepts "all" as well as "-1" for every protocol."""
    return "-1" if proto.lower() == "all" else proto


def _trusts_self(block: str) -> bool:
    return re.search(r"\bself\s*=\s*true\b", block) is not None


def _parse_sg_ref_or_str(block: str, key: str) -> str | None:
    m_ref = re.search(rf"\b{key}\s*=\s*aws_security_group\.([A-Za-z0-9_-]+)\.id", block)
    if m_ref:
        return m_ref.group(1)
    m_str = re.search(rf'\b{key}\s*=\s*"([^"]+)"', block)
    return m_str.group(1) if m_str else None


def parse_terraform_text(text: str) -> list[SecurityGroup]:
    """Parse `aws_security_group` and standalone rule resources from Terraform HCL."""
    groups: dict[str, SecurityGroup] = {}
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
                    protocol=_norm_proto(_parse_str(rule_body, "protocol", "-1")),
                    cidrs=_parse_str_list(rule_body, "cidr_blocks") + _parse_str_list(rule_body, "ipv6_cidr_blocks"),
                    source_sgs=_parse_str_list(rule_body, "security_groups") + ([res_name] if _trusts_self(rule_body) else []),
                )
            )
        for _, rule_body in _extract_braced_blocks(body, r"\begress\s*\{"):
            sg.egress.append(
                Rule(
                    from_port=_parse_int(rule_body, "from_port", 0),
                    to_port=_parse_int(rule_body, "to_port", 65535),
                    protocol=_norm_proto(_parse_str(rule_body, "protocol", "-1")),
                    cidrs=_parse_str_list(rule_body, "cidr_blocks") + _parse_str_list(rule_body, "ipv6_cidr_blocks"),
                    source_sgs=_parse_str_list(rule_body, "security_groups") + ([res_name] if _trusts_self(rule_body) else []),
                )
            )
        groups[res_name] = sg

    for direction in ("ingress", "egress"):
        r_head = rf'resource\s+"aws_vpc_security_group_{direction}_rule"\s+"([A-Za-z0-9_-]+)"\s*\{{'
        for _, body in _extract_braced_blocks(text, r_head):
            owner = _parse_sg_ref_or_str(body, "security_group_id")
            if not owner or owner not in groups:
                continue
            cidrs = []
            for key in ("cidr_ipv4", "cidr_ipv6"):
                val = _parse_str(body, key, "")
                if val:
                    cidrs.append(val)
            ref_sg = _parse_sg_ref_or_str(body, "referenced_security_group_id")
            rule = Rule(
                from_port=_parse_int(body, "from_port", 0),
                to_port=_parse_int(body, "to_port", 65535),
                protocol=_norm_proto(_parse_str(body, "ip_protocol", "-1")),
                cidrs=cidrs,
                source_sgs=[ref_sg] if ref_sg else [],
            )
            getattr(groups[owner], direction).append(rule)

    legacy = r'resource\s+"aws_security_group_rule"\s+"([A-Za-z0-9_-]+)"\s*\{'
    for _, body in _extract_braced_blocks(text, legacy):
        owner = _parse_sg_ref_or_str(body, "security_group_id")
        direction = _parse_str(body, "type", "")
        if direction not in ("ingress", "egress") or not owner or owner not in groups:
            continue
        source = _parse_sg_ref_or_str(body, "source_security_group_id")
        if _trusts_self(body):
            source = owner
        rule = Rule(
            from_port=_parse_int(body, "from_port", 0),
            to_port=_parse_int(body, "to_port", 65535),
            protocol=_norm_proto(_parse_str(body, "protocol", "-1")),
            cidrs=_parse_str_list(body, "cidr_blocks") + _parse_str_list(body, "ipv6_cidr_blocks"),
            source_sgs=[source] if source else [],
        )
        getattr(groups[owner], direction).append(rule)

    return list(groups.values())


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
    if target.is_file():
        text = target.read_text(encoding="utf-8")
        if target.suffix == ".json":
            return parse_aws_json(text)
        return parse_terraform_text(text)

    if target.is_dir():
        combined = "\n".join(p.read_text(encoding="utf-8") for p in sorted(target.glob("*.tf")))
        return parse_terraform_text(combined)

    raise FileNotFoundError(f"target not found: {target}")
