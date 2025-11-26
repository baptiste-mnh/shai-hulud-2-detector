# Shai-Hulud 2.0 Detection Script

## Objective

Detect if a Node.js project is compromised by Shai-Hulud 2.0 attack, **WITHOUT risking host machine infection**.

## Usage

### 1. Run Scans

```bash
# Scan all local projects (interactive confirmation)
./detect.sh --all

# Scan GitHub repositories
./detect.sh --github

# Scan specific directory
./detect.sh --local /path/to/project
```

### 2. View Results

Use the result viewer to see a summary table of all scans:

```bash
./result.sh
```

## Features

- **Phase 1 (Passive)**: Scans files/code without installing dependencies.
- **Phase 2 (Docker)**: Installs dependencies in an isolated container to scan `node_modules` safely.
- **Smart Filtering**: Automatically ignores monorepo sub-projects.
- **Reporting**:
  - Detailed logs: `sh2-detect-results/.../scan-report.txt`
  - JSON data: `sh2-detect-results/.../result.json`
  - Summary table: `./result.sh`

## Requirements

- **Bash** (macOS/Linux)
- **Docker** (Required for Phase 2 isolation)
- **gh CLI** (Optional, for `--github` mode)

## IoCs Detected

- **Files**: `setup_bun.js`, `bun_environment.js`, `.github/workflows/discussion.yaml`
- **Patterns**: `webhook.site`, "Sha1-Hulud", "SHA1HULUD"
- **Scripts**: `preinstall` hooks pointing to suspicious setup scripts

## ⚠️ Disclaimer

**This detection script is not 100% reliable.** While it attempts to identify common indicators of compromise (IoC) associated with Shai-Hulud 2.0, it may produce false positives or false negatives.

**Always verify results manually** and continue to:

- Review your dependencies and package.json files
- Check for suspicious scripts in your CI/CD pipelines
- Monitor your environment for unusual network activity
- Keep your security practices up to date

**Use this tool as a supplementary aid, not as a definitive security guarantee.**
