---
id: 82
title: Add an iac-security skill for Terraform, CloudFormation and cloud IAM
type: feature
version: 3.16.0
status: planned
created: 2026-10-28
---

# Plan 82: Add an iac-security skill for Terraform, CloudFormation and cloud IAM
> Type: feature · Target: v3.16.0

## 🎯 Target Scope & Boundaries
- **Core objective:** there is no Infrastructure-as-Code coverage (only Kubernetes and Docker), a real gap for vibe-coded apps that deploy to AWS or GCP. New `skills/iac-security/SKILL.md`, a grep-driven checklist with secure and insecure examples: S3 and GCS buckets without public-access block or with public ACLs, missing encryption (S3, RDS, EBS, KMS), security groups or firewall rules open to 0.0.0.0/0 on SSH/RDP/databases, IAM wildcards (`Action: "*"`, `Resource: "*"`, `iam:PassRole` chains), public RDS, hardcoded secrets in `.tf`/`.tfvars`/CloudFormation parameters and state files committed to git, remote state without encryption or locking, unpinned modules and providers (supply chain), CloudFormation/CDK equivalents, and lockfile/image-digest drift. Optional free tools (checkov, tfsec/trivy config) noted but never required.
- **Facts policy:** every claim cites the provider documentation and any example HCL is validated (`terraform validate` or `tofu validate` when available; otherwise say untested).
- **Sources and licences:** ideas only, written in our own words, nothing copied. snyk/studio-recipes iac-security (Apache-2.0, ideas and structure only; Snyk-CLI parts excluded). Overlap with `kubernetes-security` and `object-storage-security` is by cross-reference, not repetition.
- **Out of scope:** live cloud drift detection (needs cloud credentials an audit should not ask for), Kubernetes manifests already covered.

## 🏗️ Architectural Blueprint
- **Files to create:** skills/iac-security/SKILL.md
- **Files to modify:** skills/audit/SKILL.md (dispatch on *.tf, *.tfvars, template.yaml, cdk.json, Pulumi; OWASP A02/A01 rows), README.md (table and domain-skill count), SOURCES.md, the three manifests (keywords kept identical), skills/object-storage-security/SKILL.md and skills/kubernetes-security/SKILL.md (cross-reference lines)
- **Downstream impact:** freshness check: README count, manifest keywords, audit dispatch coverage, frontmatter

## ✅ Acceptance
- **Passes when:** skill and wiring exist; every grep was tested on sample HCL/YAML files; HCL snippets validated or marked untested; freshness self-check and manifests pass; README count correct.
- **Fails if:** it restates the Kubernetes or bucket-policy skills instead of linking them, or asserts a provider default that was not checked against docs.

## 🚶 Step-by-Step Checklist
- [ ] Step 1: Write skills/iac-security/SKILL.md with tested greps and cited sources -> target: skills/iac-security/SKILL.md
- [ ] Step 2: Wire into audit, README, SOURCES, manifests and sibling cross-references; freshness green -> target: skills/audit/SKILL.md, README.md, SOURCES.md, manifests
