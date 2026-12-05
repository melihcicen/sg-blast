import unittest
from sg_blast.graph import entry_matches_rule_cidrs, find_exposure_paths
from sg_blast.parser import Rule, SecurityGroup


class CidrMatchingTests(unittest.TestCase):
    def test_parent_entry_cidr_matches_narrow_subnet_rule(self):
        self.assertTrue(entry_matches_rule_cidrs("10.0.0.0/8", ["10.20.1.0/24"]))
        self.assertFalse(entry_matches_rule_cidrs("192.168.1.0/24", ["10.20.1.0/24"]))

    def test_narrow_entry_ip_hits_wildcard_rule(self):
        sg = SecurityGroup(
            sg_id="sg-web",
            name="web",
            ingress=[Rule(from_port=22, to_port=22, protocol="tcp", cidrs=["0.0.0.0/0"])],
        )
        paths = find_exposure_paths([sg], entry_cidr="198.51.100.4/32", sensitive_ports={22})
        self.assertEqual(len(paths), 1)


if __name__ == "__main__":
    unittest.main()
