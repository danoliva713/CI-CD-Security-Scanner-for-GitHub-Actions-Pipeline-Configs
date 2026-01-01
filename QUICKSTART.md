# Quick Start Guide

Get PipelineShield running in under 5 minutes!

## Step 1: Prerequisites Check

Ensure you have:
- Docker Desktop or Docker Engine + Docker Compose
- At least 2GB free RAM
- Ports 3000 and 8000 available

```bash
# Verify Docker
docker --version
docker compose version
```

## Step 2: Start PipelineShield

```bash
# One command to rule them all
docker compose up --build
```

Wait for:
- ✅ Backend: "Application startup complete"
- ✅ Frontend: "Local: http://localhost:3000"

## Step 3: Open the Dashboard

Open your browser to: **http://localhost:3000**

## Step 4: Run Your First Scan

1. Click **"New Scan"** button
2. Enter repository path: `vulnerable_workflow`
3. Keep defaults (All file types, Baseline strictness)
4. Click **"Start Scan"**
5. Wait ~5-10 seconds for completion
6. Review findings!

## Expected Results

You should see:
- **Several CRITICAL findings** (dangerous PR triggers, hardcoded credentials, curl|bash)
- **Multiple HIGH findings** (unpinned actions, script injection, secret exposure)
- **MEDIUM findings** (broad permissions, latest tags)
- **Total**: 15+ security issues detected

## Step 5: Explore Features

### View Finding Details
- Click on any finding to see:
  - Why it matters
  - How to fix (with code examples)
  - Exact file and line number

### Export Results
- Click export buttons for:
  - **SARIF** (upload to GitHub Code Scanning)
  - **JSON** (programmatic processing)
  - **CSV** (spreadsheet analysis)

### Scan Your Own Repository

Add to `docker-compose.yml`:
```yaml
services:
  backend:
    volumes:
      - ./sample_repos:/repos:ro
      - /path/to/your/repo:/repos/my-project:ro  # Add this line
```

Restart and scan `my-project`.

## Step 6: API Testing (Optional)

```bash
# Health check
curl http://localhost:8000/healthz

# Create scan via API
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "repo_path": "vulnerable_workflow",
    "file_types": ["workflows"],
    "strictness": "baseline"
  }'

# Get scan results (replace 1 with your scan ID)
curl http://localhost:8000/api/scans/1

# Export SARIF
curl "http://localhost:8000/api/export/1?format=sarif" > results.sarif.json
```

## Stopping PipelineShield

```bash
# Stop (preserves data)
docker compose down

# Stop and remove data
docker compose down -v
```

## Troubleshooting

### "Port already in use"

```bash
# Change ports in docker-compose.yml
ports:
  - "8080:8000"  # Backend
  - "3001:3000"  # Frontend
```

### "Cannot connect to Docker"

```bash
# Start Docker Desktop (Windows/Mac)
# Or start Docker daemon (Linux)
sudo systemctl start docker
```

### "Frontend shows error"

```bash
# Check backend is healthy
curl http://localhost:8000/healthz

# View logs
docker compose logs backend
docker compose logs frontend
```

## Next Steps

- Read [README.md](README.md) for full documentation
- Add custom rules in `backend/app/rules/`
- Configure rulesets in `backend/config/ruleset.yaml`
- Run tests: `docker compose exec backend pytest`

**Happy Scanning! 🛡️**
