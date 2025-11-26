#!/bin/bash

echo "┌─────────────────────────────────────┬────────────────┬────────────────────────────┐"
echo "│ Project                             │ Status         │ Details                    │"
echo "├─────────────────────────────────────┼────────────────┼────────────────────────────┤"

get_json_val() {
    local file="$1"
    local key="$2"
    grep -o "\"$key\": \"[^\"]*\"" "$file" | head -1 | sed "s/\"$key\": \"//;s/\"//"
}

get_json_num() {
    local file="$1"
    local key="$2"
    grep -o "\"$key\": [0-9]*" "$file" | head -1 | sed "s/\"$key\": //"
}

find sh2-detect-results -name "scan-report.txt" | sort | while read -r txt_file; do
    dir=$(dirname "$txt_file")
    project=$(echo "$dir" | sed 's|sh2-detect-results/||')

    json_file="$dir/result.json"
    alt_json_file="$dir/scan-report.json"

    raw_status="UNKNOWN"
    details=""

    if [ -f "$json_file" ] || [ -f "$alt_json_file" ]; then
        target_json="$json_file"
        [ -f "$alt_json_file" ] && [ ! -f "$json_file" ] && target_json="$alt_json_file"

        raw_status=$(get_json_val "$target_json" "status")
        score=$(get_json_num "$target_json" "score")

        case "$raw_status" in
            "CLEAN")      ;;
            "INFECTED")   details="$score indicators" ;;
            "SUSPICIOUS") details="$score indicators" ;;
            "ERROR")      details="Scan failed" ;;
            *)            details="$raw_status" ;;
        esac
    else
        if grep -q "✅ CLEAN" "$txt_file"; then
            raw_status="CLEAN"
        elif grep -q "❌ ERROR" "$txt_file"; then
            raw_status="ERROR"
            details="Docker failed"
        elif grep -q "🔴.*INFECTED" "$txt_file"; then
            raw_status="INFECTED"
            indicators=$(grep -oE "[0-9]+ indicators" "$txt_file" | head -1)
            details="$indicators"
        elif grep -q "⚠️.*SUSPICIOUS" "$txt_file"; then
            raw_status="SUSPICIOUS"
            indicators=$(grep -oE "[0-9]+ indicators" "$txt_file" | head -1)
            details="$indicators"
        elif grep -q "🔴 SUSPICIOUS:" "$txt_file"; then
            raw_status="SUSPICIOUS_RED"
            details=$(grep "🔴 SUSPICIOUS:" "$txt_file" | sed 's/.*🔴 SUSPICIOUS: //' | head -c 25)
        else
            raw_status="UNKNOWN"
        fi
    fi

    case "$raw_status" in
        "CLEAN")          status="✅ CLEAN      " ;;
        "ERROR")          status="❌ ERROR      " ;;
        "INFECTED")       status="🔴 INFECTED   " ;;
        "SUSPICIOUS")     status="⚠️  SUSPICIOUS " ;;
        "SUSPICIOUS_RED") status="🔴 SUSPICIOUS " ;;
        *)
            status=$(printf "%-14s" "$raw_status")
            ;;
    esac

    if [ ${#project} -gt 35 ]; then
        project_disp="...${project: -32}"
    else
        project_disp="$project"
    fi

    printf "│ %-35s │ %s │ %-26s │\n" "$project_disp" "$status" "$details"
done

echo "└─────────────────────────────────────┴────────────────┴────────────────────────────┘"
