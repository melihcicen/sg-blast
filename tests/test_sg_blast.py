import json
import unittest
from sg_blast.graph import find_exposure_paths
from sg_blast.parser import Rule, SecurityGroup, parse_aws_json, parse_terraform_text

TF_CHAIN = """
resource "aws_security_group" "alb" {
  name = "public-alb-sg"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app" {
  name = "app-tier-sg"
  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
}

resource "aws_security_group" "db" {
  name = "postgres-sg"
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}
"""


class SgBlastTests(unittest.TestCase):
    def test_finds_three_hop_transitive_db_exposure_from_terraform(self):
        groups = parse_terraform_text(TF_CHAIN)
        self.assertEqual(len(groups), 3)
        paths = find_exposure_paths(groups, entry_cidr="0.0.0.0/0", sensitive_ports={22, 5432})
        self.assertEqual(len(paths), 1)
        hit = paths[0]
        self.assertEqual(hit.target_sg, "db")
        self.assertEqual(hit.sensitive_port, 5432)
        self.assertEqual(hit.depth, 3)

    def test_ignores_unconnected_entry_cidr(self):
        restricted = SecurityGroup(
            sg_id="bastion",
            name="bastion",
            ingress=[Rule(from_port=22, to_port=22, protocol="tcp", cidrs=["198.51.100.10/32"])],
        )
        paths = find_exposure_paths([restricted], entry_cidr="203.0.113.0/24", sensitive_ports={22})
        self.assertEqual(paths, [])

    def test_parses_aws_cli_describe_security_groups_json(self):
        raw = json.dumps(
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-111",
                        "GroupName": "bastion",
                        "IpPermissions": [
                            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                        ],
                    }
                ]
            }
        )
        groups = parse_aws_json(raw)
        paths = find_exposure_paths(groups, sensitive_ports={22})
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].target_sg, "sg-111")


if __name__ == "__main__":
    unittest.main()
