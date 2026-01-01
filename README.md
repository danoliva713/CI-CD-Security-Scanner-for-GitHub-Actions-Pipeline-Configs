# PipelineShield

**Production-Quality CI/CD Security Scanner**

PipelineShield is a comprehensive security scanner for CI/CD configurations, focusing on GitHub Actions workflows, Makefiles, and pipeline configuration files. It detects security vulnerabilities and misconfigurations that could lead to supply chain attacks, privilege escalation, secrets exposure, and other critical security issues.

## Features

- **Comprehensive Security Analysis**
  - GitHub Actions workflows security scanning
  - Makefile security analysis
  - Pipeline config files (oneflow.yaml, cicd_oneflow.yaml, mpaas.yaml)
  - 8+ built-in security rules covering critical vulnerabilities

- **Multi-Format Export**
  - SARIF (for GitHub Code Scanning integration)
  - JSON (for programmatic consumption)
  - CSV (for spreadsheet analysis)

- **User-Friendly Interface**
  - Clean web dashboard
  - CLI-ready API
  - Real-time scan progress
  - Detailed finding remediation guidance

- **Production Ready**
  - Runs entirely offline (no external API calls)
  - Docker Compose orchestration
  - SQLite persistence
  - Comprehensive test suite
  - Cross-platform (Windows/macOS/Linux)

## Security Rules

### GitHub Actions (6 Rules)

| Rule ID | Title | Severity | Description |
|---------|-------|----------|-------------|
| GHA001 | Unpinned Actions | HIGH | Detects actions not pinned to commit SHAs |
| GHA002 | Overly Broad Permissions | MEDIUM | Identifies overly broad GITHUB_TOKEN permissions |
| GHA003 | Dangerous PR Triggers | CRITICAL | Detects pull_request_target with unsafe configurations |
| GHA004 | Script Injection Risk | HIGH | Finds potential script injection vulnerabilities |
| GHA005 | Self-Hosted Runner Risk | HIGH | Identifies risky self-hosted runner usage |
| GHA006 | Potential Secret Exposure | HIGH | Detects patterns that may expose secrets |

### Makefile Rules

| Rule ID | Title | Severity | Description |
|---------|-------|----------|-------------|
| MAK001 | Risky Commands | HIGH/CRITICAL | Detects curl\|bash, wget\|sh, chmod 777, sudo, hardcoded credentials, HTTP downloads |

### Pipeline Config Rules

| Rule ID | Title | Severity | Description |
|---------|-------|----------|-------------|
| PIPE001 | Pipeline Security Issues | MEDIUM | Detects missing approval gates, 'latest' tags, hardcoded credentials, missing integrity checks |

## Quick Start

### Prerequisites

- Docker and Docker Compose installed
- Git (for cloning the repository)

### Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/pipelineshield.git
cd pipelineshield
```

2. Start the application:
```bash
docker compose up --build
```

3. Access the web interface:
```
http://localhost:3000
```

The backend API will be available at `http://localhost:8000`.

### First Scan

1. Open http://localhost:3000 in your browser
2. Click "New Scan"
3. Enter `vulnerable_workflow` as the repository path
4. Select file types to scan (or choose "All file types")
5. Click "Start Scan"
6. View results with severity breakdown and detailed findings

## Scanning Your Own Repositories

### Method 1: Mount Directory in Docker Compose

Edit `docker-compose.yml` and add a volume mount under the backend service:

```yaml
services:
  backend:
    volumes:
      # ... existing volumes ...
      - /path/to/your/repo:/repos/my-repo:ro
```

Then restart:
```bash
docker compose down
docker compose up
```

In the web UI, use `my-repo` as the repository path.

### Method 2: Copy to sample_repos Directory

```bash
cp -r /path/to/your/repo ./sample_repos/my-repo
docker compose restart backend
```

Use `my-repo` as the repository path in the UI.

## API Usage

### Create a Scan

```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "repo_path": "vulnerable_workflow",
    "file_types": ["workflows", "makefiles"],
    "strictness": "baseline"
  }'
```

Response:
```json
{
  "id": 1,
  "repo_path": "vulnerable_workflow",
  "status": "pending",
  "created_at": "2024-01-15T10:30:00",
  "files_scanned": 0,
  "summary": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "info": 0,
    "total": 0
  }
}
```

### Get Scan Status

```bash
curl http://localhost:8000/api/scans/1
```

### Get Findings

```bash
# All findings
curl http://localhost:8000/api/findings/scan/1

# Filter by severity
curl http://localhost:8000/api/findings/scan/1?severity=critical

# Filter by rule
curl http://localhost:8000/api/findings/scan/1?rule_id=GHA003
```

### Export Results

```bash
# SARIF format (for GitHub Code Scanning)
curl http://localhost:8000/api/export/1?format=sarif > results.sarif.json

# JSON format
curl http://localhost:8000/api/export/1?format=json > results.json

# CSV format
curl http://localhost:8000/api/export/1?format=csv > results.csv
```

## Uploading SARIF to GitHub Code Scanning

1. Export SARIF:
```bash
curl http://localhost:8000/api/export/1?format=sarif > results.sarif.json
```

2. Upload using GitHub CLI:
```bash
gh api \
  repos/{owner}/{repo}/code-scanning/sarifs \
  -F sarif=@results.sarif.json \
  -F ref=refs/heads/main \
  -F commit_sha=$(git rev-parse HEAD)
```

Or use the GitHub Actions upload-sarif action in your workflow:
```yaml
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: results.sarif.json
```

## Running Tests

### Backend Tests

```bash
# Enter backend container
docker compose exec backend bash

# Run tests
pytest

# Run with coverage
pytest --cov=app --cov-report=html
```

### Test Specific Rules

```bash
# Test unpinned actions rule
pytest tests/test_rules/test_unpinned_actions.py -v

# Test all GitHub Actions rules
pytest tests/test_rules/test_*_actions.py -v

# Test Makefile rules
pytest tests/test_rules/test_makefile_rules.py -v
```

## Configuration

### Ruleset Configuration

Edit `backend/config/ruleset.yaml` to customize rules:

```yaml
rules:
  GHA001:  # Unpinned Actions
    enabled: true
    severity: high

  GHA003:  # Dangerous PR Triggers
    enabled: true
    severity: critical

allowlists:
  trusted_actions:
    - actions/checkout
    - actions/setup-node

  allowed_runner_labels:
    - self-hosted
    - production-approved
```

### Environment Variables

Create a `.env` file (see `.env.example`):

```bash
# Backend
DATABASE_URL=sqlite:///./data/pipelineshield.db
REPOS_PATH=/repos
CORS_ORIGINS=http://localhost:3000

# Frontend
VITE_API_URL=http://localhost:8000
```

## Architecture

```
PipelineShield/
├── backend/                 # Python FastAPI backend
│   ├── app/
│   │   ├── api/            # API endpoints
│   │   ├── models/         # Database models
│   │   ├── schemas/        # Pydantic schemas
│   │   ├── services/       # Business logic
│   │   ├── parsers/        # YAML & Makefile parsers
│   │   └── rules/          # Security rules
│   ├── tests/              # Pytest test suite
│   └── config/             # Configuration files
├── frontend/               # React + TypeScript frontend
│   └── src/
│       ├── components/     # UI components
│       ├── api/           # API client
│       └── types/         # TypeScript types
└── sample_repos/          # Sample repositories for testing
```

## Security Considerations

### For the Scanner Itself

- ✅ Read-only repository access
- ✅ No code execution from scanned repositories
- ✅ Static analysis only (no network calls during scan)
- ✅ Sandboxed Docker environment
- ✅ Input validation and sanitization

### Scanning Private Repositories

PipelineShield is designed to run locally and never sends data externally:
- All analysis is performed locally
- No external API calls
- No telemetry or phone-home
- Safe for scanning proprietary code

## Troubleshooting

### "Repository path does not exist"

- Ensure the path is correct relative to `/repos` mount
- Check docker-compose.yml volume mounts
- Verify the directory exists: `docker compose exec backend ls /repos`

### Backend won't start

- Check ports 8000 and 3000 are available
- View logs: `docker compose logs backend`
- Ensure Docker has enough resources (2GB+ RAM recommended)

### Frontend can't connect to backend

- Verify backend is running: `curl http://localhost:8000/healthz`
- Check CORS settings in `backend/app/config.py`
- Ensure `VITE_API_URL` environment variable is set correctly

### Tests failing

- Ensure you're in the backend container: `docker compose exec backend bash`
- Install test dependencies: `pip install -r requirements.txt`
- Check Python version: `python --version` (should be 3.11+)

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Add tests for new rules
4. Ensure all tests pass
5. Submit a pull request

### Adding New Rules

1. Create rule class in `backend/app/rules/`
2. Inherit from `Rule` base class
3. Implement `applies_to()` and `evaluate()` methods
4. Add rule to `get_all_rules()` in `backend/app/rules/__init__.py`
5. Write tests in `backend/tests/test_rules/`

Example:
```python
from app.rules.base import Rule, Finding, Severity

class MyCustomRule(Rule):
    def __init__(self):
        super().__init__(
            rule_id="CUSTOM001",
            title="My Custom Rule",
            severity=Severity.HIGH,
            description="Detects custom security issue",
        )

    def applies_to(self, file_type: str) -> bool:
        return file_type == "workflow"

    def evaluate(self, file_path, parsed_content, raw_content):
        findings = []
        # Your detection logic here
        return findings
```

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Acknowledgments

- GitHub Security Lab for security research
- OWASP for CI/CD security guidelines
- The open-source security community

## Support

- GitHub Issues: Report bugs and request features
- Documentation: See `/docs` folder for detailed guides
- Community: Join discussions in GitHub Discussions

---

**Built with ❤️ for the security community**
