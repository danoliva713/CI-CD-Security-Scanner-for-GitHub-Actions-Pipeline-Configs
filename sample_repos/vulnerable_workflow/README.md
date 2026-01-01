# Vulnerable Workflow Sample Repository

This repository contains intentionally vulnerable CI/CD configurations for testing PipelineShield.

## Vulnerabilities Included

### GitHub Actions Workflow (`.github/workflows/vulnerable.yml`)
- Unpinned actions (using version tags instead of commit SHAs)
- Dangerous `pull_request_target` trigger with PR code checkout
- Self-hosted runners on pull requests
- Overly broad permissions (`write-all`)
- Script injection vulnerabilities
- Secret exposure (echoing secrets, persist-credentials)
- Hardcoded credentials in environment variables

### Makefile
- Piping curl/wget to bash/sh
- Using sudo in build context
- chmod 777 (overly permissive)
- HTTP downloads (non-HTTPS)
- Hardcoded AWS credentials
- Dangerous rm -rf commands

### Pipeline Configs (oneflow.yaml, cicd_oneflow.yaml)
- Missing approval gates for production
- Using 'latest' image tags
- No artifact integrity verification
- Hardcoded credentials

## Expected Scan Results

When scanned with PipelineShield, this repository should produce:
- Multiple CRITICAL severity findings
- Multiple HIGH severity findings
- Several MEDIUM severity findings
- Some LOW and INFO findings

## Purpose

This repository is used to:
1. Test PipelineShield detection capabilities
2. Demonstrate security issues in CI/CD configurations
3. Validate SARIF export functionality
4. Serve as example output in documentation
