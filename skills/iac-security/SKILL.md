---
name: iac-security
description: Audits Infrastructure-as-Code — Terraform/OpenTofu HCL and .tfvars, CloudFormation and SAM templates, AWS CDK and Pulumi — for the cloud misconfigurations AI assistants ship when asked to "deploy this to AWS/GCP". Covers S3 and GCS buckets made public (public ACLs, Principal "*" policies, allUsers bindings, a public-access-block resource whose omitted flags default to false), storage left unencrypted (RDS and EBS, KMS keys without rotation), security groups and firewall rules open to 0.0.0.0/0 or ::/0 on SSH/RDP/database ports, publicly accessible RDS and Cloud SQL, IAM wildcards (Action "*", Resource "*", iam:PassRole on "*", trust policies with Principal "*"), literal secrets in .tf/.tfvars/CloudFormation parameters/CDK/Pulumi config, terraform.tfstate and plan files committed to git, remote state without access control or locking, unpinned modules and providers and a missing .terraform.lock.hcl, and the two drift checks that need no cloud credentials (lock file and image digest). Use whenever the project has *.tf, *.tfvars, .terraform.lock.hcl, a CloudFormation/SAM template (template.yaml, AWSTemplateFormatVersion, Transform AWS::Serverless), cdk.json, or Pulumi.yaml, or when reviewing cloud IAM policy JSON.
license: MIT
---

# Infrastructure-as-Code Security (Terraform, CloudFormation, CDK, Pulumi)

IaC turns one bad line into one bad cloud. An assistant asked to "put the uploads in S3" or "give
the Lambda access" writes whatever makes `apply` succeed: a public bucket so the image renders, a
security group open to `0.0.0.0/0` so the connection works, `Action: "*"` so the `AccessDenied`
goes away, the database password as a variable default so the plan runs. Every one of those is
valid HCL. `terraform validate` passes. The cloud accepts it.

Every HCL snippet below passed `terraform validate` (Terraform 1.16.7 in the official
`hashicorp/terraform:1.16.7` image, `init -backend=false`, providers `hashicorp/aws` 6.70.0 and
`hashicorp/google` 8.9.0). Snippets that reference a resource or variable defined elsewhere were
validated with that declaration added. The CloudFormation snippet raises no `cfn-lint` 1.38.0
errors, only its two secret warnings (W1011, W2010). Every grep was run on sample files (HCL,
CloudFormation YAML/JSON, CDK and Pulumi TypeScript/Python/YAML) holding both insecure and secure
forms, with BSD grep 2.6.0 and awk 20200816 (macOS) and GNU grep 3.8 and mawk 1.3.4 (Debian),
under bash, zsh and dash. Snippets marked *untested* were not run. Behavior cited here is
Terraform's. Confirm OpenTofu-specific behavior in its own docs.

> **Scope.** This skill covers the IaC layer. Depth lives in siblings: bucket policy, presigned URLs,
> CORS and object-level authorization → `secaudit:object-storage-security`; Kubernetes manifests,
> Helm and cluster RBAC → `secaudit:kubernetes-security`; Dockerfiles and image contents →
> `secaudit:docker-security`; credential handling, redaction and rotation → `secaudit:secrets`;
> dependency trust and lock files outside Terraform → `secaudit:supply-chain`; pipelines that run
> `terraform apply` and their OIDC trust → `secaudit:ci-cd-security`.

## When to Use

- The repo has `*.tf`, `*.tfvars`, `.terraform.lock.hcl`, `terraform.tfstate`, or a `.terraform/`
  directory (Terraform or OpenTofu).
- A YAML/JSON file declares `AWSTemplateFormatVersion` or `Transform: AWS::Serverless-2016-10-31`
  (CloudFormation, SAM), or the repo has `cdk.json` (AWS CDK) or `Pulumi.yaml` (Pulumi).
- Reviewing IAM policy JSON, a bucket policy, or a security group, wherever it is written.

## Ground Rules for an IaC Audit

- **Static only.** IaC shows what the code asks for, not what is deployed. Report a finding at the
  resource's `file:line` and say live state was not checked: that needs cloud credentials.
- **Never run `terraform plan` or `apply`, `cdk deploy`, or `pulumi up`** against the repo. They
  need credentials, and an `external` data source runs an arbitrary local program (provider docs).
  The only Terraform command an audit runs is `init -backend=false -lockfile=readonly` (§10), in a
  throwaway container with no credentials.
- **Follow values through.** `storage_encrypted = var.encrypt` and a module input are not findings
  until you read the default, the `.tfvars`, and the module's own resource.
- **Masks, not values.** Several greps below print only `file:line` or replace the literal with
  `***`. Keep it that way in the report (`secaudit:secrets` redaction rule).

### Severity

Rate on the `secaudit:audit` [Severity rubric](../audit/SKILL.md#severity-rubric) (who exploits it, what they get):

| Severity | IaC finding |
|---|---|
| Critical | Anyone gets data or a credential: literal cloud credentials or database passwords in `.tf`/`.tfvars`/templates/Pulumi config; `terraform.tfstate` or a plan file in git; a trust policy with `Principal: "*"` and no restricting `Condition` (any AWS account assumes the role); a bucket holding user data readable by `*`/`allUsers` |
| High | State readable by principals who must not hold its secrets; `iam:PassRole` on `"*"` with a launch permission, or `Action: "*"`/`AdministratorAccess`, held by a less trusted principal (a CI job that runs pull-request code); a world-open login (below) whose credential is also exposed rates by that chain |
| Medium | An SSH/RDP/database port open to `0.0.0.0/0`/`::/0`, on a publicly accessible database or host or where the code shows no address: brute force needs a weak credential the code does not show; wildcard IAM or basic GCP roles on a workload role (impact needs the workload compromised: rate the chain); unpinned module or provider and no lock file |
| Low | `publicly_accessible = true` behind a security group that admits no world CIDR; public-access-block flags off or omitted with no public grant; RDS/EBS unencrypted; KMS rotation off; no explicit S3 encryption (SSE-S3 applies anyway); no state locking; mutable ECR tags, images by tag |

Rate a chain by its outcome: a public database endpoint, a world-open port and a password in
committed state together are one Critical path.

## Helpers Used Below

Paste once per shell. `TFA` is an awk prelude: per line it sets `s` to the line with `#`, `//` and
`/* */` comments (multi-line too) and heredoc bodies removed, strings kept; `nb()` counts braces
outside strings; state resets at each file. `tf_missing` and `tf_with` take each block from its
header line to the closing brace and join its lines, so multi-line lists count. They need one
block header per line, skip `.terraform/`, and read `*.tf` only (`.tf.json` reaches the line greps
through `iac_grep`). `Q` matches an optional quote in a value position (`"*"`, `'*'` or a bare
`*`), so the greps that use it are double-quoted.

```bash
Q="[\"']?"
iac_grep() {  # iac_grep ERE: Terraform, tfvars, CloudFormation/SAM YAML and JSON
  grep -rnE --include='*.tf' --include='*.tfvars' --include='*.yaml' --include='*.yml' \
    --include='*.json' --include='*.template' --exclude-dir=.terraform --exclude-dir=node_modules \
    --exclude-dir=cdk.out -e "$1" .
}
TFA='function cl(x,   y, r, t) { y = ""
    if (hd != "") { if (x ~ ("^[[:space:]]*" hd "[[:space:]]*$")) hd = ""; return "" }
    while (x != "") { if (cm) { if (!match(x, /[*]\//)) return y; x = substr(x, RSTART + 2); cm = 0; continue }
      if (!match(x, /"([^"\\]|\\.)*"|#|\/\/|\/[*]/)) { y = y x; break }
      r = substr(x, RSTART, RLENGTH); y = y substr(x, 1, RSTART - 1); x = substr(x, RSTART + RLENGTH)
      if (r ~ /^"/) y = y r; else if (r == "/*") cm = 1; else break }
    t = y; gsub(/"([^"\\]|\\.)*"/, "", t); if (match(t, /<<-?[A-Za-z_]+/)) { hd = substr(t, RSTART, RLENGTH); sub(/^<<-?/, "", hd) }
    return y }
  function nb(x) { gsub(/"([^"\\]|\\.)*"/, "", x); return gsub(/[{]/, "{", x) - gsub(/[}]/, "}", x) }
  FNR == 1 { inb = 0; cm = 0; hd = "" }  { s = cl($0) }'
tf_scan() {  # tf_scan with|missing HEADER_ERE ERE1 [ERE2] [SKIP_ERE]
  find . -name '*.tf' -not -path '*/.terraform/*' -exec awk -v m="$1" -v h="$2" -v a="$3" -v b="${4:-.}" -v n="${5:-^$}" "$TFA"'
    !inb && s ~ h { hdr = FILENAME ":" FNR ": " $0; inb = 1; d = 0; body = "" }
    inb { body = body " " s; d += nb(s)
          if (d <= 0) { if ((m == "with") == (body ~ a && body ~ b && body !~ n)) print hdr; inb = 0 } }' {} +
}
tf_missing() { tf_scan missing "$1" "$2"; }      # blocks whose body never matches ERE
tf_with() { tf_scan with "$1" "$2" "$3" "$4"; }  # blocks matching both EREs and not SKIP_ERE
```

In `-v` patterns write `[.]` and `[{]`, never `\.`: `awk -v` turns `\.` into "any character". In
loops write `${f}`, not `$f`, before a `[` (zsh reads `$f[` as a subscript).

## 1. Public Buckets (S3, GCS)

AWS says new buckets, access points and objects don't allow public access by default, and new
buckets default to Object Ownership "Bucket owner enforced", which disables ACLs (S3 docs). A
public bucket in IaC is therefore deliberate code, and it takes several lines to write.

- **The Terraform trap:** each of the four `aws_s3_bucket_public_access_block` flags **defaults
  to `false`** (provider docs). Declaring the resource with the flags left out writes four `false`
  values over AWS's default and switches the protection off.
- **GCS:** `public_access_prevention` defaults to `"inherited"`, which enforces only when the org
  policy constraint applies, and `uniform_bucket_level_access` defaults to `false` (provider docs).
  `allUsers` is anyone on the internet and `allAuthenticatedUsers` is any Google account or service
  account (provider docs). With prevention enforced, requests authorized through those principals fail (GCS docs).

```hcl
# BAD — the block resets all four flags to false; the policy and the ACL make objects world-readable
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket = aws_s3_bucket.uploads.id
}

resource "aws_s3_bucket_policy" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.uploads.arn}/*"
    }]
  })
}

resource "aws_s3_bucket_ownership_controls" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    object_ownership = "BucketOwnerPreferred" # re-enables ACLs
  }
}

resource "aws_s3_bucket_acl" "uploads" {
  depends_on = [aws_s3_bucket_ownership_controls.uploads]
  bucket     = aws_s3_bucket.uploads.id
  acl        = "public-read"
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket = google_storage_bucket.uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
```

```hcl
# GOOD — all four flags explicit, per bucket and for the whole account; ACLs off
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    object_ownership = "BucketOwnerEnforced" # ACLs disabled
  }
}

resource "google_storage_bucket" "private_uploads" {
  name                        = "acme-private-uploads"
  location                    = "EU"
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true
}
```

CDK: `blockPublicAccess` falls back to the CloudFormation default when omitted, and
`publicReadAccess: true` refuses to synthesize unless `blockPublicAccess` allows bucket-level
public access (CDK source). So `publicReadAccess: true` in a stack is a deliberate opening.

```bash
iac_grep "acl${Q}[[:space:]]*[:=][[:space:]]*${Q}(public-read|authenticated-read)|AccessControl${Q}[[:space:]]*:[[:space:]]*${Q}(PublicRead|AuthenticatedRead)|[\"'](allUsers|allAuthenticatedUsers)[\"']|(BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)${Q}[[:space:]]*:[[:space:]]*${Q}false"
# Terraform public-access-block flags not literally true: omitted, false, a variable or commented out
# (count = flags not true, 4 = all off). object-storage-security §3 greps `= false`; this adds omission.
for f in block_public_acls block_public_policy ignore_public_acls restrict_public_buckets; do
  tf_missing '^resource "aws_s3_(bucket|account)_public_access_block"' "${f}[[:space:]]*=[[:space:]]*true"
done | sort | uniq -c
tf_missing '^resource "google_storage_bucket"' 'public_access_prevention[[:space:]]*=[[:space:]]*"enforced"'
grep -rnE 'publicReadAccess:[[:space:]]*true|public_read_access[[:space:]]*=[[:space:]]*True' --include='*.ts' --include='*.py' --exclude-dir=node_modules --exclude-dir=cdk.out .
```

Bucket policies with `Principal "*"` are in the §5 principal grep. Whether a public bucket is
*legitimate* (a static site, published assets) and what to do about it is
`secaudit:object-storage-security` §3. Do not repeat that analysis here.

## 2. Storage Left Unencrypted (RDS, EBS, KMS)

- **RDS:** `storage_encrypted` on `aws_db_instance` defaults to `false` (provider docs; the
  CloudFormation default is unencrypted too). On `aws_rds_cluster` the default is `false` for
  `provisioned` and `true` for `serverless`. RDS encrypts only **at creation**: fixing it later
  takes an encrypted snapshot copy and restore, or blue/green (RDS docs). Catch it before apply.
- **EBS:** encryption by default is a **per-Region** account setting and has no effect on existing
  volumes (EBS docs). In Terraform it is `aws_ebs_encryption_by_default`. If the repo does not
  manage it, an `aws_ebs_volume` without `encrypted = true` depends on account state you have not
  seen. Report it as Needs verification.
- **S3:** since 2023-01-05 every new upload is encrypted with SSE-S3 (S3 docs), so a bucket without
  an encryption configuration is not plaintext; a missing customer-managed KMS key is Low at most.
- **KMS:** `enable_key_rotation` defaults to `false` (provider docs; CloudFormation
  `EnableKeyRotation` likewise). Automatic rotation is optional for customer managed keys and only
  supported on symmetric keys with AWS-generated material. AWS managed keys rotate yearly (KMS docs).
  Do not flag asymmetric or HMAC keys for missing rotation.

```hcl
# BAD — storage_encrypted defaults to false
resource "aws_db_instance" "legacy" {
  identifier                  = "legacy"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
}
```

```hcl
# GOOD
resource "aws_db_instance" "main" {
  identifier                  = "main"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true # password lives in Secrets Manager, not in state
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.data.arn
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true # per Region; covers volumes created after it is on
}

resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-1a"
  size              = 50
  encrypted         = true
  kms_key_id        = aws_kms_key.data.arn
}

resource "aws_kms_key" "data" {
  description             = "app data"
  enable_key_rotation     = true # defaults to false
  deletion_window_in_days = 30
}
```

```bash
iac_grep "(storage_encrypted|encrypted|enable_key_rotation)[[:space:]]*=[[:space:]]*false|(StorageEncrypted|Encrypted|EnableKeyRotation)${Q}:[[:space:]]*${Q}false"
tf_missing '^resource "(aws_db_instance|aws_rds_cluster)"' 'storage_encrypted[[:space:]]*=[[:space:]]*true'
tf_missing '^resource "aws_ebs_volume"' 'encrypted[[:space:]]*=[[:space:]]*true'
tf_missing '^resource "aws_kms_key"' 'enable_key_rotation[[:space:]]*=[[:space:]]*true'
grep -rln 'aws_ebs_encryption_by_default' --include='*.tf' . || echo "EBS encryption by default is not managed in this repo"
# CloudFormation: RDS without StorageEncrypted: true or PubliclyAccessible: false (file-level)
for f in $(grep -rlE 'AWS::RDS::DB(Instance|Cluster)' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' .); do
  grep -qE "StorageEncrypted${Q}:[[:space:]]*${Q}true" "$f" || echo "$f: StorageEncrypted not true"
  grep -qE "PubliclyAccessible${Q}:[[:space:]]*${Q}false" "$f" || echo "$f: PubliclyAccessible not set to false"
done
```

`tf_missing` flags `storage_encrypted = var.x` too, so read the variable. A cross-Region read replica
ignores `storage_encrypted` and takes `kms_key_id` instead (provider docs).

## 3. Network Exposure: Security Groups and Firewall Rules

`0.0.0.0/0` and `::/0` are every IPv4 and every IPv6 address. On an SSH, RDP or database port, a
rule with either hands the login prompt to every scanner on the internet. AWS's own example opens
the load balancer to `0.0.0.0/0` on HTTP/HTTPS only, and puts the database behind a rule whose
source is the web servers' security group, not a CIDR (VPC docs).

- **GCP `default` network:** it comes pre-populated with `default-allow-ssh` (tcp:22) and
  `default-allow-rdp` (tcp:3389) from `0.0.0.0/0` (VPC firewall docs). These rules are not in your
  Terraform. A resource with `network = "default"` inherits them.
- **Terraform specifics:** prefer `aws_vpc_security_group_ingress_rule`, one CIDR per rule, over
  inline `ingress` blocks (provider docs). `ip_protocol = "-1"` means all protocols and all ports.

```hcl
# BAD — Postgres and SSH reachable from every IPv4 and IPv6 address
resource "aws_security_group" "db" {
  name   = "db"
  vpc_id = var.vpc_id

  ingress {
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

resource "google_compute_firewall" "admin" {
  name          = "allow-admin"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}
```

```hcl
# GOOD — the database accepts traffic from the app's security group only
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}
```

Reach admin ports through a private path (VPN, bastion, or the provider's managed session
service), not through a world-open rule.

Egress to `0.0.0.0/0` on all protocols is expected, not a finding: a new security group starts
with an allow-all outbound rule (VPC docs). So is ingress on 80/443 to a public load balancer. The
checks below read ingress only.

```bash
# Terraform: world-open ingress (ingress and dynamic "ingress" blocks, ingress = [{ on one line, rule
# resources, GCP firewalls, module inputs) on an admin/database port or all ports; non-literal ports say "read"
find . -name '*.tf' -not -path '*/.terraform/*' -exec awk "$TFA"'
  function adm(lo, hi,   i, n, p) { n = split("22 3389 3306 5432 1433 1521 6379 27017 9200 11211", p, " ")
    for (i = 1; i <= n; i++) if (p[i] + 0 >= lo + 0 && p[i] + 0 <= hi + 0) return 1; return 0 }
  function val(re,   v) { if (!match(s, re)) return ""; v = substr(s, RSTART, RLENGTH); sub(/.*=[[:space:]]*/, "", v); return v }
  !inb && s ~ /^(resource "(aws_security_group_rule|aws_vpc_security_group_ingress_rule|google_compute_firewall)"|module ")|^[[:space:]]*(ingress|dynamic "ingress")[[:space:]]*(=[[:space:]]*[[][[:space:]]*)?[{]/ {
    hdr = FILENAME ":" FNR ": " $0; inb = 1; d = 0; w = 0; out = 0; why = ""; lo = ""; hi = ""; gp = 0; pr = 0
    ing = (s ~ /ingress|^module/); gcp = (s ~ /google_compute_firewall/); mod = (s ~ /^module/) }
  inb { if (s ~ /0[.]0[.]0[.]0\/0|::\/0/ && s !~ /egress/) w = 1
    if (s ~ /type[[:space:]]*=[[:space:]]*"ingress"|source_ranges/) ing = 1
    if (s ~ /type[[:space:]]*=[[:space:]]*"egress"|"EGRESS"|^[[:space:]]*deny[[:space:]]*[{]|action[[:space:]]*=[[:space:]]*"deny"/) out = 1
    if (s ~ /protocol[[:space:]]*=[[:space:]]*("-1"|-1|"all")/) why = "all protocols"; if (s ~ /protocol[[:space:]]*=[[:space:]]*"(tcp|udp|6|17)"/) pr = 1
    if ((v = val("from_port[[:space:]]*=[[:space:]]*[^[:space:]},]+")) != "") lo = v; if ((v = val("to_port[[:space:]]*=[[:space:]]*[^[:space:]},]+")) != "") hi = v
    if (s ~ /ports[[:space:]]*=/) { gp = 1; t = s; if (t !~ /"/) why = "ports not literal: read"
      while (match(t, /"[0-9]+(-[0-9]+)?"/)) { r = substr(t, RSTART + 1, RLENGTH - 2); t = substr(t, RSTART + RLENGTH)
        n = split(r, q, "-"); if (adm(q[1], q[n])) why = "ports " r } }
    d += nb(s); if (d <= 0) { inb = 0
      if (lo != "") { if (lo !~ /^[0-9]+$/ || hi !~ /^[0-9]+$/) why = "ports " lo ": read"; else if (adm(lo, hi)) why = "ports " lo "-" hi }
      if (gcp && !gp && pr) why = "all ports"; if (mod) why = "module input: read the module"
      if (w && ing && !out && why != "") print hdr "  <- " why } }' {} +
# CloudFormation: world-open CidrIp/CidrIpv6 under SecurityGroupIngress (egress skipped); read the ports
find . \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' -o -name '*.template' \) -not -path '*/node_modules/*' -exec awk '
  FNR == 1 { e = 0 } /SecurityGroupEgress/ { e = 1 } /SecurityGroupIngress/ { e = 0 }
  !e && /CidrIp(v6)?.?[[:space:]]*:[[:space:]]*.?(0[.]0[.]0[.]0\/0|::\/0)/ { print FILENAME ":" FNR ": " $0 }' {} +
# leads, trace each to where it is used: tfvars, .tf.json, and variable or Parameter defaults
# (cidr_ipv4 = var.admin_cidr, CidrIp: !Ref SSHLocation) holding a world CIDR on the same line
grep -rnE '0\.0\.0\.0/0|::/0' --include='*.tfvars' --include='*.tfvars.json' --include='*.tf.json' .
grep -rnE '[Dd]efault"?[[:space:]]*[:=].*(0\.0\.0\.0/0|::/0)' --include='*.tf' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' --exclude-dir=node_modules --exclude-dir=.terraform .
grep -rnE 'network[[:space:]]*=[[:space:]]*"default"' --include='*.tf' .
```

Each Terraform hit names its reason (a range such as `1024-65535` covers database ports too). Open
the block before reporting. CloudFormation hits need `FromPort`/`ToPort` read by hand.

## 4. Publicly Accessible Databases

- `aws_db_instance.publicly_accessible` defaults to `false` (provider docs).
- **`aws_rds_cluster.publicly_accessible`** applies to Multi-AZ DB clusters (those with
  `db_cluster_instance_class`). It **defaults to `true`** when `db_subnet_group_name` is unset or
  `default` (provider docs).
- **CloudFormation `PubliclyAccessible`:** the default "depends on your VPC setup and the database
  subnet group" (CloudFormation docs). Set it explicitly to `false`. Never rely on omission.
- **Cloud SQL:** `ipv4_enabled = true` assigns a public IPv4 address, and an `authorized_networks`
  entry of `0.0.0.0/0` admits everyone to it (provider docs). The provider docs give no default
  for `ipv4_enabled`, so set it to `false` explicitly and use `private_network`.
- **CDK:** a `DatabaseInstance` in `SubnetType.PUBLIC` subnets is publicly accessible unless
  `publiclyAccessible: false` is set (CDK source).

Public reachability needs every subnet in the DB subnet group to be public (RDS docs): name it.

```hcl
# BAD — a public endpoint for the database
resource "aws_db_instance" "main" {
  identifier                  = "main"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  storage_encrypted           = true
  publicly_accessible         = true
}

resource "google_sql_database_instance" "main" {
  name             = "main"
  database_version = "POSTGRES_17"
  region           = "europe-west1"
  settings {
    tier = "db-f1-micro"
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "anywhere"
        value = "0.0.0.0/0"
      }
    }
  }
}
```

```hcl
# GOOD — private subnets, no public endpoint, reachable only from the app's security group
resource "aws_db_instance" "main" {
  identifier                  = "main"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  storage_encrypted           = true
  publicly_accessible         = false
  db_subnet_group_name        = aws_db_subnet_group.private.name # private subnets only
  vpc_security_group_ids      = [aws_security_group.db.id]       # §3 GOOD rule
}
```

```bash
iac_grep "(publicly_accessible|PubliclyAccessible)${Q}[[:space:]]*[:=][[:space:]]*${Q}true|ipv4_enabled[[:space:]]*=[[:space:]]*true|value[[:space:]]*=[[:space:]]*\"(0\.0\.0\.0/0|::/0)\""
# Multi-AZ DB clusters default to public without a custom subnet group: check each hit has db_cluster_instance_class
tf_missing '^resource "aws_rds_cluster"' 'publicly_accessible[[:space:]]*=[[:space:]]*false'
tf_missing '^resource "google_sql_database_instance"' 'ipv4_enabled[[:space:]]*=[[:space:]]*false'
```

The CloudFormation `PubliclyAccessible` check is the loop in §2.

## 5. IAM: Wildcards, `iam:PassRole`, Trust Policies

- **`Action: "*"` with `Resource: "*"`** is administrator access. AWS's guidance is least privilege,
  with IAM Access Analyzer to generate and validate policies (IAM docs). `"s3:*"` on `"*"` is every
  bucket in the account.
- **`iam:PassRole` on `"*"`** lets the holder hand *any* role to a service it controls, for example
  an admin role to a Lambda function it creates and invokes. AWS warns against letting a user pass
  a role with more permissions than the user should have (IAM docs). Scope `Resource` to specific
  role ARNs and add the `iam:PassedToService` condition.
- **Trust policy `Principal: "*"`** (or `{"AWS": "*"}`) lets any AWS principal, in any account,
  assume the role. AWS: do not use a wildcard principal in an Allow statement unless you intend
  public or anonymous access, "especially true for IAM role trust policies" (IAM docs). OIDC trust
  for CI (`token.actions.githubusercontent.com` and its `sub` condition) is
  `secaudit:ci-cd-security`.
- **GCP:** basic roles carry thousands of permissions. Google says do not grant them in production
  unless there is no alternative (IAM docs). Flag `roles/owner`, `roles/editor`, `roles/admin` and
  `roles/writer` on workload service accounts.

```hcl
# BAD
data "aws_iam_policy_document" "app" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "ci" {
  name = "ci"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "deploy" {
  name = "deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
}
```

```hcl
# GOOD — named actions on named resources; one passable role, one receiving service
data "aws_iam_policy_document" "app" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${var.uploads_bucket_arn}/*"]
  }
}

data "aws_iam_policy_document" "ci_pass" {
  statement {
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.lambda_exec.arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda_exec" {
  name = "lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}
```

```bash
# HCL policy documents: wildcard actions AND resources in one Allow statement (Deny skipped)
tf_with '^[[:space:]]*(statement|dynamic "statement")[[:space:]]*[{]' 'actions[[:space:]]*=[[:space:]]*[[][^]]*"([A-Za-z0-9-]+:)?[*]"' \
  'resources[[:space:]]*=[[:space:]]*[[][^]]*"[*]"' 'effect[[:space:]]*=[[:space:]]*"Deny"'
# JSON, jsonencode, CloudFormation: single-line lists only; a finding needs both in ONE statement
iac_grep "(Action|NotAction|actions|not_actions)${Q}[[:space:]]*[:=][[:space:]]*\[?[[:space:]]*${Q}(\*|[A-Za-z0-9-]+:\*)"
iac_grep "(Resource|resources)${Q}[[:space:]]*[:=][[:space:]]*\[?[[:space:]]*${Q}\*${Q}([[:space:],]|\]|$)"
iac_grep 'iam:(PassRole|\*)'
iac_grep "Principal${Q}[[:space:]]*[:=][[:space:]]*${Q}\*|AWS${Q}[[:space:]]*[:=][[:space:]]*\[?[[:space:]]*${Q}\*|identifiers[[:space:]]*=[[:space:]]*\[[[:space:]]*${Q}\*"
# multi-line lists: a lone "*", '*' or YAML "- *" item; read the key above it
grep -rnE "^[[:space:]]*(-[[:space:]]*)?${Q}\*${Q},?[[:space:]]*$" --include='*.tf' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' --exclude-dir=node_modules --exclude-dir=.terraform .
# AWS managed admin policies attached anywhere (Terraform, templates, CDK)
grep -rnE "[\"'/](AdministratorAccess|PowerUserAccess)([\"']|[[:space:]]*$)" --include='*.tf' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' --include='*.ts' --include='*.js' --include='*.py' --include='*.java' --include='*.cs' --include='*.go' --exclude-dir=node_modules --exclude-dir=cdk.out .
grep -rnE 'role[[:space:]]*=[[:space:]]*"roles/(owner|editor|admin|writer)"' --include='*.tf' .
```

Open each line-grep hit and read its statement. `AdministratorAccess` is `"*"` on `"*"`: rate it
like `Action: "*"`. `PowerUserAccess` allows everything outside most of `iam:*`, `organizations:*`
and `account:*` (AWS managed policy reference): no IAM self-escalation, but every data store and
service. On a workload role rate it by the chain, High once another finding hands over the workload.

Not findings by themselves:
- A KMS key policy statement granting `kms:*` on `"*"` to the account's own `:root` principal. That
  is the AWS default key policy, which delegates key access to IAM (KMS docs).
- A `Principal: "*"` statement narrowed by a `Condition`, which is what AWS recommends when a
  wildcard principal is needed (IAM docs). Read the condition before you report it.
- `Resource: "*"` on actions that support no resource type. AWS requires `*` for those (IAM docs),
  and the Service Authorization Reference shows them with an empty resource-type column:
  `ec2:DescribeInstances` and most `ec2:Describe*`, `logs:DescribeLogGroups`,
  `ecr:GetAuthorizationToken`. `sts:GetCallerIdentity` needs no permission at all (STS docs).
  `logs:CreateLogStream` and `logs:PutLogEvents` take a log-stream ARN: scope those.
- `Effect: Deny` (`effect = "Deny"`, CDK `Effect.DENY`) with wildcards: a guardrail, not a grant.

### CDK and Pulumi Programs

CDK stacks and Pulumi programs written in TypeScript, JavaScript or Python, and Pulumi YAML
programs, express §1–§5 in their own syntax. `Peer.anyIpv4()` is `0.0.0.0/0` and `anyIpv6()` is
`::/0` (CDK source). Grep the source rather than running `cdk synth`, which executes the app, and
read each hit:

```bash
grep -rniE 'peer[._]any_?ipv[46]\(|peer[._]ipv[46]\(.(0\.0\.0\.0/0|::/0)|(any|star)principal\(|arnprincipal\(.\*.\)|acl.?[[:space:]]*[:=][[:space:]]*.?(public-read|authenticated-read)|cidr_?(blocks|ip(v6)?).?[[:space:]]*[:=(].*(0\.0\.0\.0/0|::/0)|publicly_?accessible.?[[:space:]]*[:=(][^,;)]*true|storage_?encrypted.?[[:space:]]*[:=(][^,;)]*false|actions.?[[:space:]]*[:=][[:space:]]*\[[[:space:]]*.([a-z0-9-]+:)?\*.' \
  --include='*.ts' --include='*.js' --include='*.py' --include='*.java' --include='*.cs' --include='*.go' --include='Pulumi.yaml' --include='Pulumi.yml' \
  --exclude-dir=node_modules --exclude-dir=cdk.out . | grep -v 'Effect\.DENY'
grep -rnE "^[[:space:]]*[\"']\*[\"'],?[[:space:]]*$" --include='*.ts' --include='*.js' --include='*.py' --include='*.java' --include='*.cs' --include='*.go' --exclude-dir=node_modules . # multi-line lists: read the key above
```

## 6. Secrets in IaC Source

Terraform writes secret values in the configuration into state and plan files. Local state is a
plaintext file (Terraform docs). `sensitive = true` hides a value from CLI output only: "Terraform
still stores the values of sensitive variables in your state" (Terraform docs). The provider docs
say `aws_db_instance.password` "will be stored in the state file".

Three clean options: `manage_master_user_password = true` (RDS keeps it in Secrets Manager);
write-only arguments such as `password_wo`, stored in neither plan nor state; an `ephemeral`
variable, omitted from state and plan (Terraform docs).

```hcl
# BAD — the literal is in git, in every plan, and in state
variable "db_password" {
  type      = string
  default   = "Sup3rS3cret!"
  sensitive = true # hides CLI output only; the value is still written to state
}

resource "aws_db_instance" "main" {
  identifier        = "main"
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  allocated_storage = 20
  username          = "app"
  password          = var.db_password
  storage_encrypted = true
}

provider "aws" {
  region     = "eu-west-1"
  access_key = "AKIAEXAMPLEEXAMPLE00"
  secret_key = "notarealsecretnotarealsecretnotarealsec"
}
```

```hcl
# GOOD — no secret in config, plan or state; credentials come from the environment
provider "aws" {
  region = "eu-west-1"
}

resource "aws_db_instance" "main" {
  identifier                  = "main"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app"
  manage_master_user_password = true
  storage_encrypted           = true
}
```

- **`.tfvars`:** `terraform.tfvars` and `*.auto.tfvars` load automatically (Terraform docs). GitHub's
  Terraform `.gitignore` template excludes `*.tfvars` because they are likely to hold secrets.
  A committed `.tfvars` with sizing values only is fine. Read it.
- **CloudFormation:** `NoEcho` masks a parameter in describe calls, but **not** in the `Metadata`
  section, `Outputs`, or resource metadata. A `Default` sits in the template in plain text
  (CloudFormation docs). Use a dynamic reference instead:
  `'{{resolve:secretsmanager:MySecret:SecretString:password}}'`, or `ManageMasterUserPassword:
  true` on RDS. Even resolved secrets can surface in the receiving service (CloudFormation docs).
- **CDK:** `SecretValue.unsafePlainText()` puts the literal in the synthesized template, visible to
  anyone who can read it (CDK docs). Use `SecretValue.secretsManager()` or `SecretValue.ssmSecure()`.
  `unsafeUnwrap()` exposes a protected value. Each call needs a reason.
- **Pulumi:** `pulumi config set --secret` stores ciphertext under a `secure:` key in
  `Pulumi.<stack>.yaml`, and Pulumi calls committing that file good practice. Without `--secret`
  the value is plain text in that committed file (Pulumi docs).

```yaml
# insecure.yaml — CloudFormation (cfn-lint: W1011 dynamic references over parameters, W2010 NoEcho in Outputs)
Parameters:
  DBPassword:
    Type: String
    NoEcho: true
    Default: Sup3rS3cret!          # BAD — the default is in the template, in git
Resources:
  DB:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t4g.micro
      AllocatedStorage: "20"
      MasterUsername: app
      MasterUserPassword: !Ref DBPassword
Outputs:
  DBPasswordOut:
    Value: !Ref DBPassword          # BAD — NoEcho does not mask Outputs
```

```ts
// untested (not synthesized) — CDK
const bad = SecretValue.unsafePlainText('Sup3rS3cret!');   // BAD — literal in the template
const good = SecretValue.secretsManager('prod/db');        // GOOD — resolved at deploy time
```

```yaml
# untested (pulumi not run) — Pulumi.prod.yaml, committed
config:
  app:dbPassword: Sup3rS3cret!   # BAD — `pulumi config set app:dbPassword ...` without --secret
  app:apiToken:
    secure: AAABAKmBNcEe8Q==     # GOOD — `pulumi config set --secret`: ciphertext only
```

```bash
# literal credentials in Terraform/tfvars (value masked)
grep -rnoiE '(password|passwd|secret|token|api_key|apikey|access_key|secret_key|private_key|client_secret)[a-z0-9_]*"?[[:space:]]*[:=][[:space:]]*"[^"$]{8,}"' --include='*.tf' --include='*.tfvars' --include='*.tfvars.json' --include='*.hcl' . | sed -E 's/"[^"]{8,}"$/"***"/'
# secret-named variables with a default (value masked)
grep -rnE -A8 'variable[[:space:]]+"[^"]*(pass|secret|token|key)[^"]*"' --include='*.tf' . | grep -E 'default[[:space:]]*=[[:space:]]*"[^"]+"' | sed -E 's/"[^"]+"/"***"/'
# AWS access key ids anywhere (location only)
grep -rnoE '(AKIA|ASIA)[A-Z0-9]{16}' --exclude-dir=.git --exclude-dir=.terraform --exclude-dir=node_modules . | cut -d: -f1,2
# CloudFormation: NoEcho parameters with a Default, and literal secret properties (values masked)
grep -rnE -A4 'NoEcho' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' . | grep -E 'Default' | sed -E 's/(Default"?[[:space:]]*:[[:space:]]*).*/\1***/'
grep -rnE '(^|[[:space:]"])(MasterUserPassword|Password|SecretString|AuthToken)"?[[:space:]]*:[[:space:]]*[^!{[:space:]]' --include='*.yaml' --include='*.yml' --include='*.json' --include='*.template' . | grep -v '{{resolve:' | sed -E 's/((MasterUserPassword|Password|SecretString|AuthToken)"?[[:space:]]*:[[:space:]]*).*/\1***/'
# CDK
grep -rnE 'SecretValue\.(unsafePlainText|plainText|unsafe_plain_text|plain_text)\(|\.(unsafeUnwrap|unsafe_unwrap)\(' --include='*.ts' --include='*.js' --include='*.py' --include='*.java' --include='*.cs' --include='*.go' --exclude-dir=node_modules --exclude-dir=cdk.out .   # same languages as §5's CDK grep
# Pulumi: secret-named config keys with a plain value (no secure:) (value masked)
find . -name 'Pulumi.*.yaml' -not -path '*/node_modules/*' -exec grep -HniE '^[[:space:]]+[^:[:space:]]+:[^:[:space:]]*(password|passwd|secret|token|key)[^:[:space:]]*:[[:space:]]*[^[:space:]]' {} + | sed -E 's/^(.*:[0-9]+:[[:space:]]+[^:[:space:]]+:[^:[:space:]]+:).*/\1 ***/'
```

A secret found here is compromised: it is in git history. Rotate it, then fix the code. Rewriting
history is not enough on its own (`secaudit:secrets`).

## 7. State and Plan Files in Git

`terraform.tfstate` (and `.tfstate.backup`) holds every attribute of every resource, including
the secrets in §6, in plain text. Plan files saved with `terraform plan -out` hold the same
secrets (Terraform docs). Terraform's guidance: exclude state from Git workflows. A state file in
git history is a Critical finding even if a later commit deleted it.

```bash
# tracked now
git ls-files | grep -E '(^|/)([^/]*\.tfstate(\.[^/]*)?|[^/]*\.tfplan|tfplan|[^/]*\.tfvars(\.json)?)$|(^|/)\.terraform/'
# ever added, even if deleted since
git log --all --diff-filter=A --name-only --format= | grep -E '\.tfstate|\.tfplan$|(^|/)tfplan$|\.tfvars(\.json)?$' | sort -u
# is the ignore file in place?
grep -nE 'tfstate|\.terraform/|tfvars|tfplan' .gitignore
```

Plan file names are free-form (`-out=anything`): also look for unexplained binary files beside the
`.tf` files. Report the file and the commit, never the values. Rotate every credential the state
contains: database master password, provider tokens, generated keys.

## 8. Remote State: Who Can Read It, Encryption, Locking

Remote state removes the file from the repo, not the secrets: the state bucket's access policy is a
secret-access policy. Terraform: store state remotely, encrypt it, restrict and audit access
(Terraform docs).

- **S3 backend:** `encrypt` enables server-side encryption of state and lock files, and
  `kms_key_id` selects a KMS key. **State locking is opt-in**: `use_lockfile` defaults to `false`.
  DynamoDB locking (`dynamodb_table`) is deprecated. Enable bucket versioning to recover from
  accidental deletion (Terraform docs). On AWS S3, SSE-S3 already applies to new objects (§2),
  so a missing `encrypt` is Low. A state bucket readable by CI roles, developers or `*` is not.
- **GCS backend:** locking supported, versioning recommended, `kms_encryption_key` (Terraform docs).
- **No backend block** means local state next to the code, waiting to be committed (§7).

```hcl
# GOOD
terraform {
  backend "s3" {
    bucket       = "acme-tf-state"
    key          = "prod/terraform.tfstate"
    region       = "eu-west-1"
    encrypt      = true
    kms_key_id   = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    use_lockfile = true # defaults to false: no locking at all
  }
}
```

```bash
grep -rnE '^[[:space:]]*(backend[[:space:]]+"[a-z0-9]+"|cloud[[:space:]]*[{])' --include='*.tf' . || echo "no backend block: state is local, next to the code"
tf_missing 'backend "s3"' 'use_lockfile[[:space:]]*=[[:space:]]*true|dynamodb_table'
tf_missing 'backend "s3"' 'encrypt[[:space:]]*=[[:space:]]*true|kms_key_id'
```

If the state bucket is defined in this repo, run §1 and §5 against it as well: a public-access gap
on the state bucket is Critical.

## 9. Supply Chain: Modules, Providers, the Lock File

- **`.terraform.lock.hcl` pins providers only**, by checksum, for the root module (the directory
  you run Terraform in). Commit it (Terraform docs).
- **Modules are not locked.** Terraform "does not remember version selections for remote modules"
  and picks the newest match every time, so use exact versions (Terraform docs). A registry module
  without `version` defaults to the latest release, and `version` only works for registry sources
  (Terraform docs). A git source without `?ref=` tracks the default branch. `?ref=` takes a branch,
  tag or SHA-1 (Terraform docs). Only a full commit SHA is immutable.
- A missing provider constraint matters little with a lock file, and a lot without one.
- A module runs with your cloud credentials: vet an unknown namespace like any dependency
  (`secaudit:supply-chain`).

```hcl
# BAD — no version: newest release on every init; a git source on the default branch or a moving branch
terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws" # no version constraint
    }
  }
}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

module "vpc_git" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc"
}

module "vpc_branch" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc?ref=master"
}
```

```hcl
# GOOD — exact registry version; git source pinned to a full commit SHA (tag v6.7.3)
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.70" # the lock file pins the exact build and its checksums
    }
  }
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "6.7.3"
}

module "vpc_git" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc?ref=b3abd6df2ecf052451a361ed55b8f06f8742a795"
}
```

```bash
# registry modules without an exact version: missing, ~>, >=, or a range (local ../ and git sources excluded)
tf_missing '^module "' 'version[[:space:]]*=[[:space:]]*"=?[[:space:]]*v?[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.]+)?"|source[[:space:]]*=[[:space:]]*"(git::|git@|github[.]com/|bitbucket[.]org/|[.])'
# git module sources not pinned to a 40-character commit SHA
grep -rnE 'source[[:space:]]*=[[:space:]]*"(git::|git@|github\.com/|bitbucket\.org/)' --include='*.tf' . | grep -vE '[?&]ref=[0-9a-f]{40}"'
# providers in required_providers without a version constraint
find . -name '*.tf' -not -path '*/.terraform/*' -exec awk '
  FNR == 1 { rp = 0; inp = 0 }  /required_providers[[:space:]]*[{]/ { rp = 1; next }
  rp && /^[[:space:]]*[a-z0-9_-]+[[:space:]]*=[[:space:]]*[{]/ { name = FILENAME ":" FNR ": " $1; ver = 0; inp = 1 }
  rp && inp && /version[[:space:]]*=/ { ver = 1 }
  rp && inp && /[}]/ { if (!ver) print name " has no version constraint"; inp = 0; next }
  rp && !inp && /^[[:space:]]*[}]/ { rp = 0 }' {} +
# root modules (a backend, cloud or provider block) without a lock file beside them
for d in $(grep -rlE '^[[:space:]]*(backend[[:space:]]+"|provider[[:space:]]+"|cloud[[:space:]]*[{])' --include='*.tf' . | xargs -n1 dirname | sort -u); do
  [ -f "$d/.terraform.lock.hcl" ] || echo "no lock file: $d"
done
grep -n 'terraform.lock.hcl' .gitignore 2>/dev/null   # an ignored lock file pins nothing in CI
```

## 10. Drift You Can Check Without Cloud Credentials

Code-vs-cloud drift needs credentials (out of scope). Two drift checks need only public registries.

**Lock file vs configuration.** `terraform init -lockfile=readonly` refuses to change the lock file
but still verifies checksums against it (Terraform docs). Verified on Terraform 1.16.7, it **fails**
when the constraint no longer matches the locked version ("locked provider … does not match"),
when a provider is missing from the lock file ("Provider dependency changes detected"), and when
there is no lock file at all.

Run it on a copy of the repo, in a container with no credentials and no mounted secrets. `init`
downloads the providers and modules the repo names, and those are third-party code:

```bash
docker run --rm -v "$PWD:/w" -w /w/infra/prod hashicorp/terraform:1.16.7 \
  init -backend=false -lockfile=readonly -input=false   # mount a copy, not your working tree
```

**Image tag vs digest.** An ECS, Lambda `image_uri` or Cloud Run image tag can move with no
Terraform diff, and ECR repositories default to `MUTABLE` tags (provider docs). Pin by digest or make
the repository `IMMUTABLE`. For a public image, compare the pin with what the tag resolves to now:
`docker buildx imagetools inspect <image>:<tag> --format '{{json .Manifest.Digest}}'`.

```hcl
# GOOD — immutable tags, and the task pins a digest
resource "aws_ecr_repository" "worker" {
  name                 = "worker"
  image_tag_mutability = "IMMUTABLE"
}

resource "aws_ecs_task_definition" "worker" {
  family = "worker"
  container_definitions = jsonencode([{
    name      = "worker"
    image     = "${aws_ecr_repository.worker.repository_url}@sha256:4b1e3a5c7d9f0b2e4a6c8e0f1a3b5d7f9e1c3a5b7d9f1e3c5a7b9d1f3e5c7a9b"
    essential = true
    memory    = 512
  }])
}
```

```bash
# leads, not findings: Terraform image/image_uri and CloudFormation Image/ImageUri not pinned by digest
# (compose and Kubernetes image: keys are docker-security and kubernetes-security)
iac_grep '(image|image_uri)"?[[:space:]]*=|"?(ImageUri|Image)"?[[:space:]]*:' | grep -v '@sha256:'
tf_missing '^resource "aws_ecr_repository"' 'image_tag_mutability[[:space:]]*=[[:space:]]*"IMMUTABLE'
```

Base-image hygiene inside the image is `secaudit:docker-security`. Digest pinning in Kubernetes
manifests is `secaudit:kubernetes-security` §6.

## 11. Optional Scanners (Free, Never Required)

The greps above are the audit. A free tool that is already installed adds rule coverage. Its
output is candidate findings: confirm each against the code. Never install one without the user's
consent, and never upload the repo to a hosted scanner.

- `trivy config <dir>`: Terraform, CloudFormation, ARM, Helm and Dockerfiles (Trivy docs). **tfsec
  is now part of Trivy** (tfsec repository): do not install tfsec.
- `checkov -d <dir>` (Apache-2.0): Terraform, CloudFormation, Kubernetes and more (Checkov README).
- `cfn-lint`: W2010 (NoEcho parameter in Outputs) and W1011 (parameter instead of a dynamic
  reference for a secret), verified with 1.38.0.

## Cross-References

- `secaudit:object-storage-security` — whether a public bucket is legitimate, presigned URLs,
  CORS, object-level authorization (§1 finds the IaC; that skill judges it).
- `secaudit:kubernetes-security` (manifests, Helm, RBAC) · `secaudit:docker-security` (image
  contents) · `secaudit:supply-chain` (dependency trust beyond the Terraform lock file).
- `secaudit:secrets` — redaction, rotation and reporting of credentials found in §6–§7.
- `secaudit:ci-cd-security` — the pipeline that runs `terraform apply`, its OIDC trust and scope.
- `secaudit:postgres-security` — what happens once someone reaches the database §4 exposed.

## Sources

- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block -- four flags default to false
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_acl -- public-read ACL disables the default bucket security settings
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_ownership_controls -- BucketOwnerEnforced disables ACLs
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance -- storage_encrypted and publicly_accessible default false; password stored in state; manage_master_user_password; password_wo
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/rds_cluster -- storage_encrypted defaults by engine mode; publicly_accessible defaults true without a custom subnet group (Multi-AZ DB clusters)
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ebs_encryption_by_default -- account-level EBS default encryption per Region
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/kms_key -- enable_key_rotation defaults to false
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group -- prefer per-rule resources over inline ingress
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule -- cidr_ipv4/cidr_ipv6, ip_protocol -1 means all
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ecr_repository -- image_tag_mutability defaults to MUTABLE
- https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket -- public_access_prevention defaults to inherited; uniform_bucket_level_access defaults to false
- https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket_iam -- allUsers and allAuthenticatedUsers
- https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance -- ipv4_enabled (no default documented), authorized_networks, private_network
- https://registry.terraform.io/providers/hashicorp/external/latest/docs/data-sources/external -- the external data source runs a local program
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html -- new buckets don't allow public access by default
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html -- Bucket owner enforced is the default; ACLs disabled
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html -- SSE-S3 on all new uploads since 2023-01-05
- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html -- encrypt only at creation; snapshot copy or blue/green to fix
- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html -- publicly accessible needs all subnets public
- https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html -- Region-specific setting; no effect on existing volumes
- https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html -- rotation optional for customer managed keys; symmetric only; AWS managed keys yearly
- https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html -- default key policy grants kms:* to the account root
- https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html -- database rules sourced from the web tier's security group; new groups allow all outbound
- https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html -- least privilege, IAM Access Analyzer
- https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html -- PassRole risk, iam:PassedToService
- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html -- no wildcard principal in Allow unless public access is intended; especially trust policies
- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html -- actions without resource-level permissions take Resource "*"
- https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html -- most Describe actions list no resource type
- https://docs.aws.amazon.com/service-authorization/latest/reference/list_logs.html -- DescribeLogGroups no resource type; CreateLogStream/PutLogEvents take log-stream
- https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecr.html -- GetAuthorizationToken no resource type
- https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html -- no permissions required
- https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html -- Action "*" on Resource "*"
- https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html -- NotAction iam:*, organizations:*, account:*
- https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/parameters-section-structure.html -- NoEcho does not mask Metadata or Outputs
- https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/dynamic-references-secretsmanager.html -- {{resolve:secretsmanager:...}} pattern; value may surface in the target service
- https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/security-best-practices.html -- do not embed credentials in templates
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html -- StorageEncrypted default unencrypted; PubliclyAccessible default depends on the VPC
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kms-key.html -- EnableKeyRotation not enabled by default
- https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.SecretValue.html -- unsafePlainText visible in the template; secretsManager/ssmSecure; unsafeUnwrap
- https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_s3.Bucket.html -- Bucket blockPublicAccess / publicReadAccess
- https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/aws-s3/lib/bucket.ts -- blockPublicAccess default is the CloudFormation default; publicReadAccess requires bucket-level public access
- https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/aws-ec2/lib/peer.ts -- Peer.anyIpv4 / anyIpv6
- https://github.com/aws/aws-cdk/blob/main/packages/aws-cdk-lib/aws-rds/lib/instance.ts -- publiclyAccessible defaults true in public subnets; storageEncrypted default
- https://docs.cloud.google.com/storage/docs/public-access-prevention -- enforced prevention overrides allUsers/allAuthenticatedUsers
- https://docs.cloud.google.com/storage/docs/uniform-bucket-level-access -- ACLs disabled, IAM only
- https://docs.cloud.google.com/firewall/docs/firewalls -- default network pre-populated with default-allow-ssh/rdp from 0.0.0.0/0
- https://docs.cloud.google.com/iam/docs/roles-overview -- basic roles: do not grant in production unless no alternative
- https://developer.hashicorp.com/terraform/language/manage-sensitive-data -- secrets in state and plan files; local state is plaintext; exclude from Git; state security practices
- https://developer.hashicorp.com/terraform/language/manage-sensitive-data/write-only -- write-only arguments are not stored in plan or state
- https://developer.hashicorp.com/terraform/language/values/variables -- sensitive values still in state; ephemeral; tfvars load order
- https://developer.hashicorp.com/terraform/language/backend/s3 -- encrypt, kms_key_id, use_lockfile defaults false, DynamoDB locking deprecated, versioning
- https://developer.hashicorp.com/terraform/language/backend/gcs -- locking supported, versioning, kms_encryption_key
- https://developer.hashicorp.com/terraform/language/files/dependency-lock -- commit the lock file; checksums; modules not locked; root-module location
- https://developer.hashicorp.com/terraform/language/block/module -- version only for registry modules; defaults to latest
- https://developer.hashicorp.com/terraform/language/modules/configuration -- git ref: branch, tag or SHA-1; default branch without ref
- https://developer.hashicorp.com/terraform/cli/commands/init -- -lockfile=readonly verifies checksums without updating
- https://github.com/github/gitignore/blob/main/Terraform.gitignore -- ignore *.tfstate and *.tfvars
- https://www.pulumi.com/docs/iac/concepts/secrets/ -- config set --secret, secure: values in Pulumi.<stack>.yaml
- https://trivy.dev/docs/latest/guide/scanner/misconfiguration/ -- trivy config for Terraform, CloudFormation and more
- https://github.com/aquasecurity/tfsec -- tfsec is now part of Trivy
- https://github.com/bridgecrewio/checkov -- Checkov, Apache-2.0
- https://github.com/snyk/studio-recipes -- Apache-2.0 iac-security recipe used as inspiration only; wording and examples here are original
