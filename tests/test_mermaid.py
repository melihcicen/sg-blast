import unittest
from sg_blast.graph import find_exposure_paths, render_mermaid
from sg_blast.parser import parse_terraform_text

SAMPLE = '''
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "cache" {
  name = "redis"
  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.web.id]
  }
}
'''


class MermaidTests(unittest.TestCase):
    def test_renders_deduplicated_mermaid_graph(self):
        paths = find_exposure_paths(parse_terraform_text(SAMPLE), sensitive_ports={6379})
        graph = render_mermaid(paths)
        self.assertTrue(graph.startswith("flowchart LR"))
        self.assertIn("tcp/443", graph)
        self.assertIn("tcp/6379", graph)


if __name__ == "__main__":
    unittest.main()
