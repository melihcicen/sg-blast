import unittest
from sg_blast.graph import find_exposure_paths
from sg_blast.parser import parse_terraform_text

TF_INLINE_SELF = '''
resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    self      = true
  }
}
'''

TF_LEGACY_SELF = '''
resource "aws_security_group" "web" {
  name = "web-sg"
}
resource "aws_security_group_rule" "web_https" {
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
resource "aws_security_group_rule" "web_ssh_self" {
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  self              = true
}
'''


class SelfRuleTests(unittest.TestCase):
    def test_inline_self_rule_reaches_peer_members(self):
        paths = find_exposure_paths(parse_terraform_text(TF_INLINE_SELF), sensitive_ports={22})
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].depth, 2)
        self.assertEqual(paths[0].hops[1]["from"], "web")
        self.assertEqual(paths[0].hops[1]["to"], "web")

    def test_legacy_self_rule_reaches_peer_members(self):
        paths = find_exposure_paths(parse_terraform_text(TF_LEGACY_SELF), sensitive_ports={22})
        self.assertEqual([(p.target_sg, p.sensitive_port, p.depth) for p in paths], [("web", 22, 2)])

    def test_no_self_rule_means_no_peer_path(self):
        tf = TF_INLINE_SELF.replace("self      = true", "")
        paths = find_exposure_paths(parse_terraform_text(tf), sensitive_ports={22})
        self.assertEqual(paths, [])

    def test_self_hop_is_not_repeated(self):
        paths = find_exposure_paths(parse_terraform_text(TF_INLINE_SELF), sensitive_ports={22, 443}, max_depth=6)
        self.assertTrue(all(p.depth <= 2 for p in paths))


if __name__ == "__main__":
    unittest.main()
