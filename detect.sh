#!/bin/bash

# Shai-Hulud 2.0 Detection Script
# Usage: ./detect.sh [project-path]
#   - With path: scans specific project
#   - Without path: interactive menu

# ==========================================
# CONFIGURATION & CONSTANTS
# ==========================================

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Global Configuration
OUTPUT_DIR="sh2-detect-results"
DOCKER_IMAGE_NAME="sh2-detect:latest"

# IoCs to detect
SUSPICIOUS_FILES=(
  "setup_bun.js"
  "bun_environment.js"
  ".github/workflows/discussion.yaml"
  "cloud.json"
  "contents.json"
  "environment.json"
  "truffleSecrets.json"
)

# Regex for malicious patterns (Combined for grep optimization)
SUSPICIOUS_PATTERNS_REGEX="webhook\.site|Sha1-Hulud|SHA1HULUD"

# State Variables
DOCKER_IMAGE_BUILT=false
TEMP_FILES=()

# ==========================================
# UTILITIES
# ==========================================

# JSON Helper
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}" # escape backslashes
  s="${s//\"/\\\"}" # escape quotes
  s="${s//$'\n'/ }" # replace newlines with space
  s="${s//$'\r'/}"  # remove carriage returns
  s="${s//$'\t'/\\t}" # escape tabs
  echo "$s"
}

# Cleanup function called on exit
cleanup() {
  # Clean up temp files
  for file in "${TEMP_FILES[@]}"; do
    if [ -f "$file" ]; then rm -f "$file"; fi
    if [ -d "$file" ]; then rm -rf "$file"; fi
  done

  # Remove Docker image if we built it
  if [ "$DOCKER_IMAGE_BUILT" = "true" ]; then
    echo ""
    echo -e "${BLUE}[*] Cleaning up Docker resources...${NC}"
    docker rmi "$DOCKER_IMAGE_NAME" &>/dev/null || true
  fi
}

# Handle interrupts
on_interrupt() {
  echo -e "\n${YELLOW}Interrupted by user.${NC}"
  cleanup
  exit 130
}

# Register cleanup traps
trap cleanup EXIT
trap on_interrupt INT TERM

register_temp_file() {
  TEMP_FILES+=("$1")
}

print_header() {
  clear
  echo "==================================="
  echo "Shai-Hulud 2.0 Detection Tool"
  echo "==================================="
  echo ""
}

# Spinner for long operations
show_spinner() {
  local pid=$1
  local delay=0.1
  local spinstr='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'

  while kill -0 $pid 2>/dev/null; do
    local temp=${spinstr#?}
    printf " [%c]  " "$spinstr"
    spinstr=$temp${spinstr%"$temp"}
    sleep $delay
    printf "\b\b\b\b\b\b"
  done
  printf "      \b\b\b\b\b\b"
}

log_to_file() {
  local message="$1"
  local file="$2"

  if [ -n "$file" ]; then
    # Strip ANSI color codes for file output
    echo -e "$message" | sed 's/\x1B\[[0-9;]*[JKmsu]//g' >> "$file"
  fi
}

log_and_print() {
  local message="$1"
  local file="$2"
  echo -e "$message"
  log_to_file "$message" "$file"
}

setup_output_directory() {
  local mode="$1"  # "github" or "local"
  mkdir -p "$OUTPUT_DIR/$mode"
}

get_output_filename() {
  local mode="$1"     # "github" or "local"
  local project="$2"  # project name or path

  if [ "$mode" = "github" ]; then
    echo "$OUTPUT_DIR/github/$project/scan-report.txt"
  else
    local sanitized_path="${project//\//__}"
    echo "$OUTPUT_DIR/local/$sanitized_path/scan-report.txt"
  fi
}

# ==========================================
# DOCKER MANAGEMENT
# ==========================================

create_dockerfile() {
  local pkg_manager="$1"  # "npm", "yarn", or "pnpm"
  local dockerfile_path="/tmp/sh2-detect-Dockerfile-$$"
  register_temp_file "$dockerfile_path"

  cat > "$dockerfile_path" << EOF
FROM node:18-alpine
WORKDIR /scan
RUN apk add --no-cache grep findutils
COPY package.json package-lock.json* yarn.lock* pnpm-lock.yaml* ./
RUN npm config set ignore-scripts true
EOF

  # Use the detected package manager for optimal installation
  # We use '||' to fallback to standard install if strict install (ci/frozen) fails
  # This ensures scanning continues even if lockfiles are out of sync
  case "$pkg_manager" in
    pnpm)
      cat >> "$dockerfile_path" << 'EOF'
RUN npm install -g pnpm --force && (pnpm install --frozen-lockfile || pnpm install)
EOF
      ;;
    yarn)
      cat >> "$dockerfile_path" << 'EOF'
RUN (yarn install --frozen-lockfile --ignore-engines || yarn install --ignore-engines)
EOF
      ;;
    npm|*)
      cat >> "$dockerfile_path" << 'EOF'
RUN npm ci --legacy-peer-deps || npm install --legacy-peer-deps
EOF
      ;;
  esac

  cat >> "$dockerfile_path" << 'EOF'
CMD ["/bin/sh"]
EOF

  echo "$dockerfile_path"
}

ensure_docker_image() {
  # If already built, skip
  if [ "$DOCKER_IMAGE_BUILT" = "true" ]; then
    return 0
  fi

  echo -e "${BLUE}[*] Preparing Docker environment (building base image)...${NC}"

  if ! command -v docker &> /dev/null; then
    echo -e "${RED}Error: Docker is not installed or not running.${NC}"
    return 1
  fi

  DOCKER_IMAGE_BUILT=true
  return 0
}

build_project_image() {
  local project_path="$1"
  local pkg_manager="$2"  # "npm", "yarn", or "pnpm"
  local temp_dockerfile
  temp_dockerfile=$(create_dockerfile "$pkg_manager")

  local local_dockerfile="$project_path/.sh2-detect.Dockerfile"
  cp "$temp_dockerfile" "$local_dockerfile"

  local log_file="/tmp/docker-build-$$.log"
  register_temp_file "$log_file"

  echo -n "    Building isolated environment..."

  # Build using the local Dockerfile within the context
  (docker build -t "$DOCKER_IMAGE_NAME" -f "$local_dockerfile" "$project_path" > "$log_file" 2>&1) &
  local pid=$!
  show_spinner $pid
  wait $pid
  local ret=$?

  # Cleanup local Dockerfile
  rm -f "$local_dockerfile"

  echo ""
  if [ $ret -ne 0 ]; then
    echo -e "${RED}    Docker build failed. See report for details.${NC}"
    # Append build log to output file if possible, or just keep it for debug
    return 1
  fi
  return 0
}

# ==========================================
# SCANNING LOGIC
# ==========================================

detect_package_manager() {
  local path="$1"
  if [ -f "$path/package-lock.json" ]; then echo "npm"; return 0; fi
  if [ -f "$path/yarn.lock" ]; then echo "yarn"; return 0; fi
  if [ -f "$path/pnpm-lock.yaml" ]; then echo "pnpm"; return 0; fi
  if [ -f "$path/package.json" ]; then return 2; fi # No lock file
  return 1 # Not a node project
}

run_phase1_passive_scan() {
  local project_path="$1"
  local report_file="$2"
  local json_file="$3"
  local findings=0

  echo -e "${CYAN}[*] PHASE 1: PASSIVE SCAN${NC}"
  log_and_print "--- PHASE 1: PASSIVE SCAN ---" "$report_file"

  # Initialize/Append to JSON phase 1 array (we'll use a temporary file for the array content)
  local p1_json_temp="/tmp/sh2-p1-json-$$.txt"
  register_temp_file "$p1_json_temp"
  : > "$p1_json_temp"

  # 1. Check Package Manager
  echo -n "  [1/4] Detecting package manager... "
  local pkg_mgr
  pkg_mgr=$(detect_package_manager "$project_path")
  local pm_ret=$?

  if [ $pm_ret -eq 1 ]; then
     echo -e "${RED}✗ Not a Node.js project${NC}"
     log_and_print "    ${RED}Error: Not a Node.js project (no package.json)${NC}" "$report_file"
     echo "0"
     return 0
  elif [ $pm_ret -eq 2 ]; then
     pkg_mgr="npm"
  fi

  echo -e "${GREEN}✓ $pkg_mgr${NC}"
  log_and_print "    Package Manager: $pkg_mgr" "$report_file"

  # 2. Suspicious Files
  echo -n "  [2/4] Checking suspicious files... "
  log_and_print "    Scanning for suspicious files..." "$report_file"
  for file in "${SUSPICIOUS_FILES[@]}"; do
    if [ -f "$project_path/$file" ]; then
      echo -e "\n      ${RED}⚠️  Found: $file${NC}"
      log_and_print "    ${RED}⚠️  Found: $file${NC}" "$report_file"
      findings=$((findings + 1))

      # JSON log
      local esc_file
      esc_file=$(json_escape "$file")
      echo "{\"type\": \"suspicious_file\", \"details\": \"Found $esc_file\"}," >> "$p1_json_temp"
    fi
  done
  if [ $findings -eq 0 ]; then
    echo -e "${GREEN}✓ None found${NC}"
  fi

  # 3. Malicious Patterns (Optimized Grep)
  echo -n "  [3/4] Searching for malicious patterns... "
  log_and_print "    Scanning for malicious code patterns..." "$report_file"
  local grep_out="/tmp/sh2-grep-$$.txt"
  register_temp_file "$grep_out"

  grep -r -E "$SUSPICIOUS_PATTERNS_REGEX" "$project_path" \
       --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist --exclude-dir=build \
       2>/dev/null | head -n 20 > "$grep_out"

  if [ -s "$grep_out" ]; then
    echo ""
    while IFS= read -r line; do
      echo -e "      ${RED}⚠️  Pattern match: $line${NC}"
      log_and_print "    ${RED}⚠️  Pattern match: $line${NC}" "$report_file"
      findings=$((findings + 1))

      # JSON log
      local esc_line
      esc_line=$(json_escape "$line")
      echo "{\"type\": \"pattern_match\", \"details\": \"$esc_line\"}," >> "$p1_json_temp"
    done < "$grep_out"
  else
    echo -e "${GREEN}✓ None found${NC}"
  fi

  # 4. Preinstall Scripts
  if [ -f "$project_path/package.json" ]; then
    echo -n "  [4/4] Checking preinstall scripts... "
    if grep -q '"preinstall"' "$project_path/package.json"; then
      if grep -q 'setup_bun' "$project_path/package.json"; then
        echo -e "${RED}✗ SUSPICIOUS: points to setup_bun!${NC}"
        log_and_print "    ${YELLOW}⚠️  Found preinstall script in package.json${NC}" "$report_file"
        log_and_print "    ${RED}🔴 SUSPICIOUS: preinstall points to setup_bun!${NC}" "$report_file"
        findings=$((findings + 1))

        echo "{\"type\": \"suspicious_script\", \"details\": \"preinstall points to setup_bun\"}," >> "$p1_json_temp"
      else
        echo -e "${YELLOW}⚠️  Found (checking...)${NC}"
        log_and_print "    ${YELLOW}⚠️  Found preinstall script in package.json${NC}" "$report_file"

        echo "{\"type\": \"info\", \"details\": \"Found preinstall script\"}," >> "$p1_json_temp"
      fi
    else
      echo -e "${GREEN}✓ None${NC}"
    fi
  fi

  # Write findings to json file if provided
  if [ -n "$json_file" ]; then
      cat "$p1_json_temp" >> "$json_file"
  fi

  echo ""
  echo "$findings"
}

run_phase2_docker_scan() {
  local project_path="$1"
  local report_file="$2"
  local json_file="$3"
  local findings=0

  echo ""
  echo -e "${CYAN}[*] PHASE 2: DOCKER SCAN${NC}"
  log_and_print "" "$report_file"
  log_and_print "--- PHASE 2: DOCKER SCAN ---" "$report_file"

  local p2_json_temp="/tmp/sh2-p2-json-$$.txt"
  register_temp_file "$p2_json_temp"
  : > "$p2_json_temp"

  if ! ensure_docker_image; then
    echo -e "  ${RED}✗ Docker not available${NC}"
    log_and_print "    ${YELLOW}Skipping Phase 2: Docker not available.${NC}" "$report_file"

    echo "{\"type\": \"error\", \"details\": \"Docker not available\"}," >> "$p2_json_temp"
    if [ -n "$json_file" ]; then cat "$p2_json_temp" >> "$json_file"; fi

    echo "0"
    return 1
  fi

  # Detect package manager for optimal Docker build
  local pkg_mgr
  pkg_mgr=$(detect_package_manager "$project_path")
  local pm_ret=$?
  if [ $pm_ret -ne 0 ]; then
    pkg_mgr="npm"  # Fallback
  fi

  echo -n "  [1/2] Building Docker image (installing dependencies with $pkg_mgr)... "
  if ! build_project_image "$project_path" "$pkg_mgr"; then
    echo -e "${YELLOW}✗ Failed${NC}"
    log_and_print "    ${YELLOW}Skipping Phase 2: Failed to build environment.${NC}" "$report_file"

    # Check if failure is due to local/monorepo packages (acceptable skip)
    local build_log="/tmp/docker-build-$$.log"
    if [ -f "$build_log" ]; then
      if grep -q "404 Not Found.*is not in this registry" "$build_log" 2>/dev/null; then
        echo -e "    ${YELLOW}Note: Likely monorepo with local packages (cannot install in isolation).${NC}"
        log_and_print "    Note: Build failed due to local/monorepo packages. This is expected for monorepo sub-projects.${NC}" "$report_file"

        echo "{\"type\": \"warning\", \"details\": \"Build failed (monorepo/local packages)\"}," >> "$p2_json_temp"
        if [ -n "$json_file" ]; then cat "$p2_json_temp" >> "$json_file"; fi

        echo "0"
        return 0  # Not a critical error, just skip Phase 2
      fi
      log_and_print "    Build Logs:" "$report_file"
      cat "$build_log" >> "$report_file"
    fi

    echo "{\"type\": \"error\", \"details\": \"Docker build failed\"}," >> "$p2_json_temp"
    if [ -n "$json_file" ]; then cat "$p2_json_temp" >> "$json_file"; fi

    echo "PHASE2_ERROR"
    return 1
  fi
  echo -e "${GREEN}✓ Done${NC}"

  echo -n "  [2/2] Scanning node_modules for IoCs... "
  log_and_print "    Scanning node_modules in isolated environment..." "$report_file"

  local scan_out="/tmp/docker-scan-$$.txt"
  register_temp_file "$scan_out"

  # Execute scan inside container
  (
    # Check suspicious files
    for file in "${SUSPICIOUS_FILES[@]}"; do
      docker run --rm "$DOCKER_IMAGE_NAME" find /scan/node_modules -name "$file" 2>/dev/null | sed "s|^|FILE:|g" >> "$scan_out"
    done

    # Check patterns
    docker run --rm "$DOCKER_IMAGE_NAME" grep -r -l -E "$SUSPICIOUS_PATTERNS_REGEX" /scan/node_modules 2>/dev/null | head -n 10 | sed "s|^|PATTERN:|g" >> "$scan_out"
  ) &

  local pid=$!
  show_spinner $pid
  wait $pid
  echo ""

  if [ -s "$scan_out" ]; then
    echo ""
    while IFS= read -r line; do
      if [[ $line == FILE:* ]]; then
        echo -e "      ${RED}⚠️  Found in node_modules: ${line#FILE:}${NC}"
        log_and_print "    ${RED}⚠️  Found in node_modules: ${line#FILE:}${NC}" "$report_file"
        findings=$((findings + 1))

        local esc_line
        esc_line=$(json_escape "${line#FILE:}")
        echo "{\"type\": \"suspicious_file_module\", \"details\": \"Found $esc_line\"}," >> "$p2_json_temp"
      elif [[ $line == PATTERN:* ]]; then
        echo -e "      ${RED}⚠️  Pattern found in node_modules: ${line#PATTERN:}${NC}"
        log_and_print "    ${RED}⚠️  Pattern found in node_modules: ${line#PATTERN:}${NC}" "$report_file"
        findings=$((findings + 1))

        local esc_line
        esc_line=$(json_escape "${line#PATTERN:}")
        echo "{\"type\": \"pattern_match_module\", \"details\": \"$esc_line\"}," >> "$p2_json_temp"
      fi
    done < "$scan_out"
  else
    echo -e "${GREEN}✓ None found${NC}"
    log_and_print "    ✓ Clean (no indicators found in node_modules)" "$report_file"
  fi

  if [ -n "$json_file" ]; then cat "$p2_json_temp" >> "$json_file"; fi

  echo ""
  echo "$findings"
}

scan_single_project() {
  local project_path="$1"
  local mode="$2"
  local project_name="$3"

  local output_file
  output_file=$(get_output_filename "$mode" "$project_name")
  mkdir -p "$(dirname "$output_file")"
  : > "$output_file"

  # JSON Output File
  local json_output_file="$(dirname "$output_file")/result.json"
  : > "$json_output_file"

  # Temp files for JSON fragments
  local p1_json_file="/tmp/sh2-p1-frag-$$.json"
  local p2_json_file="/tmp/sh2-p2-frag-$$.json"
  register_temp_file "$p1_json_file"
  register_temp_file "$p2_json_file"
  : > "$p1_json_file"
  : > "$p2_json_file"

  echo -e "${BLUE}Scanning: $project_name${NC}"
  echo "Path: $project_path"

  log_to_file "Scan Date: $(date)" "$output_file"
  log_to_file "Project: $project_name" "$output_file"

  # Phase 1
  local p1_findings
  p1_findings=$(run_phase1_passive_scan "$project_path" "$output_file" "$p1_json_file" | tail -n 1)

  # Phase 2: Always execute for complete scan
  local p2_findings
  p2_findings=$(run_phase2_docker_scan "$project_path" "$output_file" "$p2_json_file" | tail -n 1)

  # Summary & Status Logic
  local status_code="UNKNOWN"
  local final_score=0

  # Check for error return from Phase 2 (captured in variable)
  if [ "$p2_findings" = "PHASE2_ERROR" ]; then
     final_score=$p1_findings
     if [ "$p1_findings" -gt 0 ]; then
         status_code="INFECTED"
         log_and_print "${RED}🔴 INFECTED ($p1_findings indicators found in Phase 1)${NC}" "$output_file"
         log_and_print "${YELLOW}⚠️  Note: Phase 2 (Docker) failed, but Phase 1 confirmed infection.${NC}" "$output_file"
     else
         status_code="ERROR"
         log_and_print "${RED}❌ ERROR: Phase 2 (Docker) failed to run correctly.${NC}" "$output_file"
         log_and_print "Phase 1 was clean, but deep scan (Phase 2) could not complete." "$output_file"
         log_and_print "Please check the logs above for Docker build errors." "$output_file"
     fi

     log_and_print "Report saved to: $output_file" "$output_file"
     log_and_print "JSON report saved to: $json_output_file" "$output_file"
     echo -e "${BLUE}-----------------------------------${NC}"

     # Generate JSON
     cat > "$json_output_file" << EOF
{
  "project": "$(json_escape "$project_name")",
  "path": "$(json_escape "$project_path")",
  "scan_date": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "status": "$status_code",
  "score": $final_score,
  "phases": {
    "passive": {
      "findings": [
$(sed '$ s/,$//' "$p1_json_file")
      ]
    },
    "docker": {
      "error": true,
      "findings": [
$(sed '$ s/,$//' "$p2_json_file")
      ]
    }
  }
}
EOF
     return 2
  fi

  local total_findings=$((p1_findings + p2_findings))
  final_score=$total_findings

  echo ""
  if [ $total_findings -eq 0 ]; then
    status_code="CLEAN"
    log_and_print "${GREEN}✅ CLEAN${NC}" "$output_file"
  elif [ $total_findings -ge 3 ]; then
    status_code="INFECTED"
    # Multiple indicators = confirmed infection
    log_and_print "${RED}🔴 INFECTED ($total_findings indicators)${NC}" "$output_file"
  else
    status_code="SUSPICIOUS"
    # 1-2 indicators = suspicious but not confirmed
    log_and_print "${YELLOW}⚠️  SUSPICIOUS ($total_findings indicators)${NC}" "$output_file"
  fi

  log_and_print "Report saved to: $output_file" "$output_file"
  log_and_print "JSON report saved to: $json_output_file" "$output_file"
  echo -e "${BLUE}-----------------------------------${NC}"

  # Generate JSON
  cat > "$json_output_file" << EOF
{
  "project": "$(json_escape "$project_name")",
  "path": "$(json_escape "$project_path")",
  "scan_date": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "status": "$status_code",
  "score": $final_score,
  "phases": {
    "passive": {
      "findings": [
$(sed '$ s/,$//' "$p1_json_file")
      ]
    },
    "docker": {
      "findings": [
$(sed '$ s/,$//' "$p2_json_file")
      ]
    }
  }
}
EOF

  # Return status for counters
  if [ $total_findings -eq 0 ]; then return 0; fi
  if [ $total_findings -lt 3 ]; then return 1; fi # Suspicious
  return 2 # Infected
}

# ==========================================
# DISCOVERY & MENUS
# ==========================================

find_github_repos() {
  local output_list_file="$1"
  echo -n "[*] Fetching GitHub repositories..."

  if ! command -v gh &> /dev/null; then
    echo -e "\n${RED}Error: gh CLI not installed.${NC}"
    return 1
  fi

  local json_file="/tmp/gh-repos-$$.json"
  register_temp_file "$json_file"
  local parsed_file="/tmp/gh-repos-parsed-$$.txt"
  register_temp_file "$parsed_file"

  # Fetch user repos
  if ! gh repo list --limit 200 --json name,owner,description --template '{{range .}}{{ .owner.login }}/{{ .name }}{{"\n"}}{{end}}' > "$parsed_file" 2>/dev/null; then
    echo -e "\n${RED}Failed to fetch repositories. Check authentication.${NC}"
    return 1
  fi

  # Fetch organization repos
  echo -n " (including organizations)..."
  local orgs_file="/tmp/gh-orgs-$$.json"
  register_temp_file "$orgs_file"

  # Get list of organizations
  if gh api user/orgs --jq '.[].login' > "$orgs_file" 2>/dev/null; then
    while IFS= read -r org; do
      [ -z "$org" ] && continue
      # Fetch repos for each org (limit per org to avoid too many requests)
      gh repo list "$org" --limit 100 --json name,owner,description --template '{{range .}}{{ .owner.login }}/{{ .name }}{{"\n"}}{{end}}' 2>/dev/null >> "$parsed_file"
    done < "$orgs_file"
  fi

  echo ""

  # Filter for package.json
  : > "$output_list_file"

  local count=0

  echo "[*] Checking repositories..."

  # Remove duplicates and check for package.json
  local count=0
  while IFS= read -r repo; do
     [ -z "$repo" ] && continue
     # Check for package.json existence
     if gh api "repos/$repo/contents/package.json" &>/dev/null; then
         echo "$repo" >> "$output_list_file"
         count=$((count + 1))
         echo -n "."
     fi
  done < <(sort -u "$parsed_file")

  echo ""
  if [ ! -s "$output_list_file" ]; then
    echo "No relevant repositories found."
    return 1
  fi

  echo -e "${GREEN}Found $count Node.js repos.${NC}"
  return 0
}

scan_github_mode() {
  local specific_repo="$1" # Optional: specific repo to scan
  setup_output_directory "github"

  local to_scan="/tmp/sh2-scan-list-$$.txt"
  register_temp_file "$to_scan"
  : > "$to_scan"

  if [ -n "$specific_repo" ]; then
    # Scan specific repo provided via CLI
    echo "$specific_repo" >> "$to_scan"
  else
    # Interactive selection
    local targets_file="/tmp/gh-targets-$$.txt"
    register_temp_file "$targets_file"

    if ! find_github_repos "$targets_file"; then
      return
    fi

    echo -e "\nRepositories found:"
    nl -w3 -s") " "$targets_file"

    echo -e "\n${YELLOW}Enter numbers to scan (space separated) or 'all':${NC}"
    read -r selection

    if [ "$selection" = "all" ]; then
      cp "$targets_file" "$to_scan"
    else
      for num in $selection; do
        sed -n "${num}p" "$targets_file" | awk '{print $1}' >> "$to_scan" # trim potential args
      done
    fi
  fi

  while read -r repo; do
    [ -z "$repo" ] && continue
    echo -e "\n${CYAN}Processing $repo...${NC}"

    local clone_dir="/tmp/sh2-clone-$$-${repo//\//-}"
    # Don't register clone_dir in global temp if we want to inspect later?
    # No, we should clean it up.

    # Check if repo exists or user has access before cloning (only for direct input)
    if [ -n "$specific_repo" ]; then
        if ! gh repo view "$repo" &>/dev/null; then
            echo -e "${RED}Error: Repository '$repo' not found or not accessible.${NC}"
            continue
        fi
    fi

    if gh repo clone "$repo" "$clone_dir" -- --depth 1 &>/dev/null; then
      # Always force Phase 2 in this updated logic
      scan_single_project "$clone_dir" "github" "$repo"
      rm -rf "$clone_dir"
    else
      echo -e "${RED}Failed to clone $repo${NC}"
    fi
  done < "$to_scan"
}

scan_local_interactive() {
  local scan_all="$1" # "all" to scan all projects, empty for interactive selection
  setup_output_directory "local"

  echo "[*] Searching for package.json files in standard directories..."
  local found_projects="/tmp/sh2-local-found-$$.txt"
  register_temp_file "$found_projects"

  # Optimized find: Limit depth, exclude common junk
  local search_roots=("$HOME/Projects" "$HOME/code" "$HOME/dev" "$HOME/workspace" "$HOME/Documents")

  for root in "${search_roots[@]}"; do
    if [ -d "$root" ]; then
      find "$root" -maxdepth 4 -type f -name "package.json" \
        -not -path "*/node_modules/*" -not -path "*/.*/*" \
        -exec dirname {} \; 2>/dev/null >> "$found_projects"
    fi
  done

  if [ ! -s "$found_projects" ]; then
    echo "No projects found."
    return
  fi

  # Sort and filter nested projects (monorepo optimization)
  local filtered_projects="/tmp/sh2-local-filtered-$$.txt"
  register_temp_file "$filtered_projects"
  sort "$found_projects" | uniq > "$found_projects.sorted"

  # Filter logic: keep only root projects
  awk '
    BEGIN { last="" }
    {
      current = $0
      # Check if current is a subdirectory of last kept project
      if (last == "" || index(current, last "/") != 1) {
        print current
        last = current
      }
    }
  ' "$found_projects.sorted" > "$filtered_projects"

  # Replace original list with filtered list
  mv "$filtered_projects" "$found_projects"

  local total
  total=$(wc -l < "$found_projects" | tr -d ' ')

  echo -e "\nProjects found (roots only): $total"
  nl -w3 -s") " "$found_projects"

  if [ "$scan_all" = "all" ]; then
    echo -e "\n${YELLOW}Scan all $total projects? (y/n):${NC} "
    read -r -n 1 confirm
    echo ""
    if [[ ! $confirm =~ ^[Yy]$ ]]; then
      echo "Cancelled."
      return
    fi

    # Scan all projects
    local count=0
    while IFS= read -r proj; do
      [ -z "$proj" ] && continue
      count=$((count + 1))
      echo -e "\n${CYAN}[$count/$total]${NC}"
      scan_single_project "$proj" "local" "$(basename "$proj")" "true"
    done < "$found_projects"
  else
    # Interactive selection
    echo -e "\n${YELLOW}Enter numbers to scan (space separated):${NC}"
    read -r selection

    for num in $selection; do
      local proj
      proj=$(sed -n "${num}p" "$found_projects")
      if [ -n "$proj" ]; then
         scan_single_project "$proj" "local" "$(basename "$proj")"
      fi
    done
  fi
}

# ==========================================
# MAIN
# ==========================================

main() {
  # CLI Argument Parsing
  case "$1" in
    --github)
      if [ -n "$2" ]; then
        # Scan specific GitHub repo
        scan_github_mode "$2"
      else
        # Interactive GitHub mode
        scan_github_mode
      fi
      return 0
      ;;
    --all)
        # Find and scan all local projects with confirmation
        scan_local_interactive "all"
        return 0
        ;;
    --local)
      if [ -n "$2" ]; then
        # Scan specific local directory provided
        if [ -d "$2" ]; then
           # Verify it has a package.json to be a valid target
           if [ ! -f "$2/package.json" ]; then
             echo -e "${RED}Error: No package.json found in $2${NC}"
             exit 1
           fi
           scan_single_project "$2" "local" "$(basename "$2")"
        else
           echo -e "${RED}Error: Directory '$2' not found.${NC}"
           exit 1
        fi
      else
        # Scan current directory (same as interactive option 1)
        if [ ! -f "package.json" ]; then
           echo -e "${RED}No package.json in current directory.${NC}"
           exit 1
        fi
        scan_single_project "$(pwd)" "local" "$(basename "$(pwd)")"
      fi
      return 0
      ;;
    *)
      if [ -n "$1" ]; then
        # Direct path mode (legacy support for ./detect.sh /path)
        if [ -d "$1" ]; then
          scan_single_project "$1" "local" "$(basename "$1")"
        else
          echo -e "${RED}Error: Directory '$1' not found.${NC}"
          echo "Usage: $0 [path] | --local [path] | --github [repo] | --all"
          exit 1
        fi
      else
        # Interactive Mode
        print_header
        echo "1) Scan current directory"
        echo "2) Scan GitHub repositories"
        echo "3) Find and scan local projects"
        echo ""
        read -p "Select option (1-3): " choice

        case $choice in
          1)
            if [ ! -f "package.json" ]; then
               echo -e "${RED}No package.json in current directory.${NC}"
               exit 1
            fi
            scan_single_project "$(pwd)" "local" "$(basename "$(pwd)")"
            ;;
          2) scan_github_mode ;;
          3) scan_local_interactive "" ;;
          *) echo "Invalid choice" ;;
        esac
      fi
      ;;
  esac
}

main "$@"
