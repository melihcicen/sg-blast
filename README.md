# sg-blast

Zero-dependency static analyzer that maps **multi-hop lateral movement** across AWS Security Groups from Terraform (`*.tf`) or `aws ec2 describe-security-groups` JSON exports.

Most policy linters check single security group rules in isolation (`0.0.0.0/0` on port `22`). In real environments, breaches chain across trust boundaries: public ALB (`443`) -> app tier (`8080`) -> internal admin or database (`5432`, `6379`, `22`). `sg-blast` builds the directed SG-to-SG reachability graph and finds every transitive exposure path from an entry CIDR.

Terraform input can use inline `ingress`/`egress` blocks, `aws_security_group_rule`, or the newer `aws_vpc_security_group_ingress_rule` / `aws_vpc_security_group_egress_rule` resources.

## Usage

Analyze a Terraform directory from `0.0.0.0/0`:

```bash
python3 -m sg_blast.cli ./path/to/vpc --entry 0.0.0.0/0 --sensitive-ports 22,3389,5432,6379
```

Analyze an AWS CLI snapshot:

```bash
aws ec2 describe-security-groups > sgs.json
python3 -m sg_blast.cli sgs.json --json
```

Upload findings to GitHub code scanning:

```bash
python3 -m sg_blast.cli ./infra --format sarif > sg-blast.sarif
```

Exits `1` if any multi-hop or direct path reaches a sensitive port from `--entry`, so it can gate CI pipelines.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
