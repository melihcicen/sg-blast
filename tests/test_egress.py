import unittest
from sg_blast.graph import find_unrestricted_egress
from sg_blast.parser import Rule, SecurityGroup


class EgressAuditTests(unittest.TestCase):
    def test_flags_open_all_protocol_egress_only(self):
        open_sg = SecurityGroup(
            sg_id="app",
            name="app",
            egress=[Rule(from_port=0, to_port=0, protocol="-1", cidrs=["0.0.0.0/0"])],
        )
        tight_sg = SecurityGroup(
            sg_id="alb",
            name="alb",
            egress=[Rule(from_port=8080, to_port=8080, protocol="tcp", cidrs=["10.20.11.0/24"])],
        )
        hits = find_unrestricted_egress([open_sg, tight_sg])
        self.assertEqual([h["sg_id"] for h in hits], ["app"])


if __name__ == "__main__":
    unittest.main()
