import unittest
from sg_blast.graph import find_exposure_paths
from sg_blast.parser import parse_terraform_text

TF_MODERN = '''
resource "aws_security_group" "edge" {
  name = "edge-sg"
}
resource "aws_security_group" "rds" {
  name = "rds-sg"
}
resource "aws_vpc_security_group_ingress_rule" "edge_https" {
  security_group_id = aws_security_group.edge.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "rds_from_edge" {
  security_group_id            = aws_security_group.rds.id
  referenced_security_group_id = aws_security_group.edge.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}
'''


class StandaloneRuleResourceTests(unittest.TestCase):
    def test_parses_standalone_vpc_sg_rules(self):
        groups = parse_terraform_text(TF_MODERN)
        paths = find_exposure_paths(groups, sensitive_ports={5432})
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].depth, 2)


if __name__ == "__main__":
    unittest.main()
