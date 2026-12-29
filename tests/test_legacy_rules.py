import unittest
from sg_blast.graph import find_exposure_paths, find_unrestricted_egress
from sg_blast.parser import parse_terraform_text

TF_LEGACY = '''
resource "aws_security_group" "alb" {
  name = "alb-sg"
}
resource "aws_security_group" "app" {
  name = "app-sg"
}
resource "aws_security_group_rule" "alb_https" {
  type              = "ingress"
  security_group_id = aws_security_group.alb.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
resource "aws_security_group_rule" "app_ssh_from_alb" {
  type                     = "ingress"
  security_group_id        = aws_security_group.app.id
  source_security_group_id = aws_security_group.alb.id
  from_port                = 22
  to_port                  = 22
  protocol                 = "tcp"
}
resource "aws_security_group_rule" "app_out" {
  type              = "egress"
  security_group_id = aws_security_group.app.id
  from_port         = 0
  to_port           = 0
  protocol          = "all"
  cidr_blocks       = ["0.0.0.0/0"]
}
'''

TF_IPV6_FIRST = '''
resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["2001:db8::/32"]
    cidr_blocks      = ["0.0.0.0/0"]
  }
}
'''


class LegacyRuleResourceTests(unittest.TestCase):
    def test_parses_legacy_rules_into_owning_groups(self):
        groups = {g.sg_id: g for g in parse_terraform_text(TF_LEGACY)}
        self.assertEqual(len(groups["alb"].ingress), 1)
        self.assertEqual(groups["app"].ingress[0].source_sgs, ["alb"])
        self.assertEqual(len(groups["app"].egress), 1)

    def test_finds_two_hop_path_through_legacy_rules(self):
        paths = find_exposure_paths(parse_terraform_text(TF_LEGACY), sensitive_ports={22})
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].target_sg, "app")
        self.assertEqual(paths[0].depth, 2)

    def test_protocol_all_counts_as_every_protocol(self):
        hits = find_unrestricted_egress(parse_terraform_text(TF_LEGACY))
        self.assertEqual([h["sg_id"] for h in hits], ["app"])

    def test_rule_for_unknown_group_is_skipped(self):
        tf = TF_LEGACY.replace("aws_security_group.app.id\n  source", "aws_security_group.missing.id\n  source")
        groups = {g.sg_id: g for g in parse_terraform_text(tf)}
        self.assertEqual(groups["app"].ingress, [])

    def test_ipv6_list_does_not_shadow_ipv4_list(self):
        rule = parse_terraform_text(TF_IPV6_FIRST)[0].ingress[0]
        self.assertEqual(rule.cidrs, ["0.0.0.0/0", "2001:db8::/32"])


if __name__ == "__main__":
    unittest.main()
