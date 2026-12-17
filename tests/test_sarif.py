import json
import unittest

from sg_blast.graph import ExposurePath
from sg_blast.sarif import to_sarif


def path(hops):
    return ExposurePath(target_sg="sg-db", target_name="db", sensitive_port=5432, hops=hops)


class SarifTest(unittest.TestCase):
    def test_direct_exposure_is_error_and_chain_is_warning(self):
        direct = path([{"from": "0.0.0.0/0", "to": "sg-db", "ports": "tcp/5432"}])
        chained = path(
            [
                {"from": "0.0.0.0/0", "to": "sg-web", "ports": "tcp/443"},
                {"from": "sg-web", "to": "sg-db", "ports": "tcp/5432"},
            ]
        )
        results = to_sarif([direct, chained], "main.tf")["runs"][0]["results"]
        self.assertEqual([r["level"] for r in results], ["error", "warning"])
        self.assertIn("0.0.0.0/0 -> sg-web -> sg-db", results[1]["message"]["text"])

    def test_no_findings_is_still_valid_json(self):
        doc = json.loads(json.dumps(to_sarif([], "main.tf")))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
