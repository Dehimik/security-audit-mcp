---
name: audit-dependencies
description: Audit software dependencies for known vulnerabilities using OSV.dev and GitHub Advisory databases.
---

Use this skill when you need to verify if the packages used in a project have any reported CVEs or security flaws.

## Tools
- `audit_dependencies`: Pass a list of package names, versions, and ecosystems (npm, pypi, go, etc.) to get a detailed security report.

## Process
1. Identify dependencies from files like `package.json`, `requirements.txt`, or `go.mod`.
2. Extract the exact versions being used.
3. Call `audit_dependencies` to check for risks.
4. Report vulnerabilities with severity, description, and suggested fix versions.
