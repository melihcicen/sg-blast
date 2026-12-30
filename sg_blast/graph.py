"""Directed Security Group reachability graph & BFS attack-path solver."""

import ipaddress
from collections import deque
from dataclasses import dataclass
from .parser import Rule, SecurityGroup


@dataclass
class ExposurePath:
    target_sg: str
    target_name: str
    sensitive_port: int
    hops: list[dict]

    @property
    def depth(self) -> int:
        return len(self.hops)


def port_in_rule(port: int, rule: Rule) -> bool:
    if rule.protocol == "-1":
        return True
    if rule.from_port == 0 and rule.to_port == 0 and rule.protocol == "-1":
        return True
    return rule.from_port <= port <= rule.to_port


def port_range_label(rule: Rule) -> str:
    if rule.protocol == "-1":
        return "ALL"
    if rule.from_port == rule.to_port:
        return f"{rule.protocol}/{rule.from_port}"
    return f"{rule.protocol}/{rule.from_port}-{rule.to_port}"


def entry_matches_rule_cidrs(entry_cidr: str, rule_cidrs: list[str]) -> bool:
    if entry_cidr in rule_cidrs:
        return True
    try:
        entry_net = ipaddress.ip_network(entry_cidr, strict=False)
    except ValueError:
        return False

    for raw in rule_cidrs:
        if entry_cidr == "0.0.0.0/0" and raw == "::/0":
            return True
        try:
            rule_net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if entry_net.version != rule_net.version:
            continue
        if entry_net.overlaps(rule_net):
            return True
    return False


def find_exposure_paths(
    groups: list[SecurityGroup],
    entry_cidr: str = "0.0.0.0/0",
    sensitive_ports: set[int] | None = None,
    max_depth: int = 6,
) -> list[ExposurePath]:
    """Find shortest multi-hop paths from `entry_cidr` to sensitive ports across SGs."""
    if sensitive_ports is None:
        sensitive_ports = {22, 3389, 5432, 3306, 6379, 27017}

    by_id = {g.sg_id: g for g in groups}
    sg_edges: dict[str, list[tuple[str, Rule]]] = {g.sg_id: [] for g in groups}
    for g in groups:
        for rule in g.ingress:
            for src in rule.source_sgs:
                if src in sg_edges:
                    sg_edges[src].append((g.sg_id, rule))

    queue: deque[tuple[str, list[dict]]] = deque()
    visited_best: dict[str, int] = {}

    for g in groups:
        for rule in g.ingress:
            if entry_matches_rule_cidrs(entry_cidr, rule.cidrs):
                hop = {"from": entry_cidr, "to": g.sg_id, "ports": port_range_label(rule), "rule": rule}
                queue.append((g.sg_id, [hop]))
                visited_best[g.sg_id] = 1

    findings: list[ExposurePath] = []
    seen_targets: set[tuple[str, int]] = set()

    while queue:
        cur_id, path = queue.popleft()
        cur_sg = by_id[cur_id]
        last_rule: Rule = path[-1]["rule"]

        for s_port in sorted(sensitive_ports):
            if port_in_rule(s_port, last_rule) and (cur_id, s_port) not in seen_targets:
                seen_targets.add((cur_id, s_port))
                clean_hops = [{k: v for k, v in h.items() if k != "rule"} for h in path]
                findings.append(
                    ExposurePath(
                        target_sg=cur_id,
                        target_name=cur_sg.name,
                        sensitive_port=s_port,
                        hops=clean_hops,
                    )
                )

        if len(path) >= max_depth:
            continue

        for next_id, rule in sg_edges.get(cur_id, []):
            next_depth = len(path) + 1
            if next_id == cur_id:
                # a group that trusts itself lets one member reach the next: allow that hop once
                if path[-1]["from"] == cur_id:
                    continue
            else:
                if next_id in visited_best and visited_best[next_id] < next_depth:
                    continue
                if any(h["to"] == next_id for h in path):
                    continue
                visited_best[next_id] = next_depth
            hop = {"from": cur_id, "to": next_id, "ports": port_range_label(rule), "rule": rule}
            queue.append((next_id, path + [hop]))

    findings.sort(key=lambda f: (f.depth, f.target_sg, f.sensitive_port))
    return findings


def find_unrestricted_egress(groups: list[SecurityGroup]) -> list[dict]:
    """Flag security groups allowing wide all-traffic outbound egress."""
    flagged = []
    for g in groups:
        for rule in g.egress:
            if rule.protocol == "-1" and ("0.0.0.0/0" in rule.cidrs or "::/0" in rule.cidrs):
                flagged.append({"sg_id": g.sg_id, "name": g.name, "cidrs": rule.cidrs})
                break
    return flagged


def render_mermaid(findings: list[ExposurePath]) -> str:
    def _node(raw: str) -> str:
        return "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in raw)

    lines = ["flowchart LR"]
    edges: set[str] = set()
    for f in findings:
        for h in f.hops:
            src_id = _node(h["from"])
            dst_id = _node(h["to"])
            edge = f'  {src_id}["{h["from"]}"] -->|"{h["ports"]}"| {dst_id}["{h["to"]}"]'
            if edge not in edges:
                edges.add(edge)
                lines.append(edge)
    if len(lines) == 1:
        lines.append('  ok["No exposed sensitive paths"]')
    return "\n".join(lines)
