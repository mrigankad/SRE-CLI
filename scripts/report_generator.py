#!/usr/bin/env python3
"""
Generate standardized reverse engineering reports.

Usage:
    python report_generator.py --template <type> --data <json> --output <file>

Templates:
- executive_summary
- artifact_inventory
- architecture_reconstruction
- behavior_notes
- investigation_log
- final_report
"""

import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, Optional


REPORT_TEMPLATES = {
    "executive_summary": """# Executive Summary

**Analysis Date:** {date}  
**Analyst:** {analyst}  
**Target:** {target_name}  
**Version:** {version}  
**Authorization:** {authorization}

---

## Overview

{overview}

## Technology Stack

| Aspect | Finding | Confidence |
|--------|---------|------------|
| Platform | {platform} | {platform_confidence} |
| Language | {language} | {language_confidence} |
| Architecture | {architecture} | {architecture_confidence} |
| Framework | {framework} | {framework_confidence} |
| Compiler | {compiler} | {compiler_confidence} |

## Key Findings

### Critical
{critical_findings}

### Important
{important_findings}

### Informational
{informational_findings}

## Gaps and Limitations

{gaps}

## Recommendations

{recommendations}
""",

    "artifact_inventory": """# Artifact Inventory

**Generated:** {date}  
**Total Files:** {total_files}  
**Total Size:** {total_size}

---

## File Listing

| Path | Size | Type | MD5 | SHA256 | Entropy | Notes |
|------|------|------|-----|--------|---------|-------|
{file_table}

## By Type

### Executables
{executables}

### Libraries
{libraries}

### Configuration Files
{configs}

### Resources/Assets
{resources}

## High Entropy Files (>7.5)

| File | Entropy | Likely Cause |
|------|---------|--------------|
{entropy_table}

## Checksums Summary

```
MD5 (overall):    {md5_overall}
SHA1 (overall):   {sha1_overall}
SHA256 (overall): {sha256_overall}
```
""",

    "architecture_reconstruction": """# Architecture Reconstruction

## Component Overview

```
{component_diagram}
```

## Modules/Services

| Module | Purpose | Interfaces | Dependencies |
|--------|---------|------------|--------------|
{module_table}

## Data Flow

### Input Flows
{input_flows}

### Internal Flows
{internal_flows}

### Output Flows
{output_flows}

## External Integrations

| Service/Protocol | Purpose | Data Exchanged | Authentication |
|------------------|---------|----------------|----------------|
{integration_table}

## Database Schema (If applicable)

| Table | Purpose | Key Columns | Relationships |
|-------|---------|-------------|---------------|
{schema_table}

## Configuration Dependencies

{config_dependencies}
""",

    "investigation_log": """# Investigation Log

**Case/Project:** {case_name}  
**Started:** {start_date}  
**Analyst:** {analyst}

---

## Log Entries

{log_entries}

## Open Questions

{open_questions}

## Blockers

{blockers}

## Hypotheses to Test

{hypotheses}
""",

    "final_report": """# Reverse Engineering Report

**Title:** Analysis of {target_name}  
**Date:** {date}  
**Analyst:** {analyst}  
**Classification:** {classification}  
**Authorization:** {authorization}

---

## 1. Executive Summary

{executive_summary}

## 2. Scope and Objectives

- **Scope:** {scope}
- **Objectives:** {objectives}
- **Limitations:** {limitations}

## 3. Methodology

### Tools Used
{tools_used}

### Approach
{approach}

## 4. Findings

### 4.1 Architecture
{architecture_findings}

### 4.2 Dependencies
{dependency_findings}

### 4.3 Data Flows
{data_flow_findings}

### 4.4 Security Observations
{security_findings}

## 5. Artifacts

### 5.1 Files Analyzed
{files_analyzed}

### 5.2 IOCs (If applicable)
- **Hashes:** {iocs_hashes}
- **Network:** {iocs_network}
- **Registry:** {iocs_registry}
- **Files:** {iocs_files}

## 6. Recommendations

### 6.1 Migration
{migration_recommendations}

### 6.2 Security
{security_recommendations}

### 6.3 Further Analysis
{further_analysis}

## 7. Appendices

### A. Raw Data
{raw_data_links}

### B. Scripts Used
{scripts_used}

### C. Timeline
{timeline}

---

**End of Report**
"""
}


def generate_executive_summary(data: Dict[str, Any]) -> str:
    """Generate executive summary report."""
    template = REPORT_TEMPLATES["executive_summary"]
    
    # Set defaults for missing fields
    defaults = {
        "date": datetime.now().strftime("%Y-%m-%d"),
        "analyst": "[Analyst Name]",
        "target_name": "[Target Name]",
        "version": "[Version]",
        "authorization": "[Authorization Details]",
        "overview": "[Overview paragraph]",
        "platform": "[Platform]",
        "platform_confidence": "Medium",
        "language": "[Language]",
        "language_confidence": "Medium",
        "architecture": "[Architecture]",
        "architecture_confidence": "Medium",
        "framework": "[Framework]",
        "framework_confidence": "Medium",
        "compiler": "[Compiler]",
        "compiler_confidence": "Medium",
        "critical_findings": "- [Critical finding]",
        "important_findings": "- [Important finding]",
        "informational_findings": "- [Informational finding]",
        "gaps": "- [Gap or limitation]",
        "recommendations": "1. [Recommendation]"
    }
    
    defaults.update(data)
    return template.format(**defaults)


def generate_artifact_inventory(data: Dict[str, Any]) -> str:
    """Generate artifact inventory report."""
    template = REPORT_TEMPLATES["artifact_inventory"]
    
    # Generate file table
    files = data.get("files", [])
    file_table_rows = []
    for f in files[:50]:  # Limit to 50 files
        row = f"| {f.get('path', 'N/A')[:30]} | {f.get('size', 0):,} | {f.get('type', 'N/A')[:20]} | {f.get('md5', 'N/A')[:8]}... | {f.get('sha256', 'N/A')[:8]}... | {f.get('entropy', 'N/A')} | {f.get('notes', '')} |"
        file_table_rows.append(row)
    
    file_table = "\n".join(file_table_rows) if file_table_rows else "| [No files listed] | | | | | | |"
    
    # Generate entropy table
    high_entropy = [f for f in files if isinstance(f.get('entropy'), (int, float)) and f.get('entropy', 0) > 7.5]
    entropy_rows = []
    for f in high_entropy[:20]:
        row = f"| {f.get('path', 'N/A')[:40]} | {f.get('entropy', 'N/A')} | {f.get('entropy_note', 'Unknown')} |"
        entropy_rows.append(row)
    
    entropy_table = "\n".join(entropy_rows) if entropy_rows else "| [No high entropy files] | | |"
    
    defaults = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "total_files": len(files),
        "total_size": "[Calculate total]",
        "file_table": file_table,
        "executables": "- [List executables]",
        "libraries": "- [List libraries]",
        "configs": "- [List configs]",
        "resources": "- [List resources]",
        "entropy_table": entropy_table,
        "md5_overall": "[Overall MD5]",
        "sha1_overall": "[Overall SHA1]",
        "sha256_overall": "[Overall SHA256]"
    }
    
    defaults.update(data)
    return template.format(**defaults)


def generate_investigation_log(data: Dict[str, Any]) -> str:
    """Generate investigation log."""
    template = REPORT_TEMPLATES["investigation_log"]
    
    entries = data.get("entries", [])
    log_entries = []
    
    for entry in entries:
        log_entry = f"""### {entry.get('timestamp', 'YYYY-MM-DD HH:MM')} - {entry.get('action_name', 'Action')}

**Action:** {entry.get('action', 'What was done')}

**Tool:** {entry.get('tool', 'Tool used')}

**Findings:**
{entry.get('findings', '- [Finding]')}

**Interpretation:** {entry.get('interpretation', 'What this means')}

**Confidence:** {entry.get('confidence', 'Medium')}

**Next Step:** {entry.get('next_step', 'What follows')}

---
"""
        log_entries.append(log_entry)
    
    defaults = {
        "case_name": data.get("case_name", "[Case Name]"),
        "start_date": data.get("start_date", datetime.now().strftime("%Y-%m-%d")),
        "analyst": data.get("analyst", "[Analyst Name]"),
        "log_entries": "\n".join(log_entries) if log_entries else "### [No entries yet]\n\n[Start logging your investigation]",
        "open_questions": "1. [What is unknown]",
        "blockers": "- [What's preventing progress]",
        "hypotheses": "1. [Hypothesis] → [Test approach]"
    }
    
    return template.format(**defaults)


def generate_final_report(data: Dict[str, Any]) -> str:
    """Generate comprehensive final report."""
    template = REPORT_TEMPLATES["final_report"]
    
    defaults = {
        "target_name": "[Target Name]",
        "date": datetime.now().strftime("%Y-%m-%d"),
        "analyst": "[Analyst Name]",
        "classification": "Internal",
        "authorization": "[Authorization]",
        "executive_summary": "[Executive summary]",
        "scope": "[Scope]",
        "objectives": "[Objectives]",
        "limitations": "[Limitations]",
        "tools_used": "- [Tool list]",
        "approach": "[Approach description]",
        "architecture_findings": "[Architecture findings]",
        "dependency_findings": "[Dependency findings]",
        "data_flow_findings": "[Data flow findings]",
        "security_findings": "[Security findings]",
        "files_analyzed": "[Files list]",
        "iocs_hashes": "[Hashes]",
        "iocs_network": "[Network indicators]",
        "iocs_registry": "[Registry keys]",
        "iocs_files": "[File paths]",
        "migration_recommendations": "[Migration recs]",
        "security_recommendations": "[Security recs]",
        "further_analysis": "[Further analysis]",
        "raw_data_links": "[Links]",
        "scripts_used": "[Scripts]",
        "timeline": "[Timeline]"
    }
    
    defaults.update(data)
    return template.format(**defaults)


def main():
    parser = argparse.ArgumentParser(
        description="Generate standardized reverse engineering reports"
    )
    parser.add_argument(
        "--template", "-t",
        required=True,
        choices=list(REPORT_TEMPLATES.keys()),
        help="Report template to use"
    )
    parser.add_argument(
        "--data", "-d",
        help="JSON file with report data"
    )
    parser.add_argument(
        "--output", "-o",
        required=True,
        help="Output file path"
    )
    parser.add_argument(
        "--interactive", "-i",
        action="store_true",
        help="Interactive mode - prompt for key values"
    )
    
    args = parser.parse_args()
    
    # Load data
    data = {}
    if args.data:
        with open(args.data) as f:
            data = json.load(f)
    
    # Generate report
    generators = {
        "executive_summary": generate_executive_summary,
        "artifact_inventory": generate_artifact_inventory,
        "investigation_log": generate_investigation_log,
        "final_report": generate_final_report
    }
    
    if args.template == "architecture_reconstruction":
        # Use template directly with data substitution
        report = REPORT_TEMPLATES[args.template]
        for key, value in data.items():
            placeholder = "{" + key + "}"
            if placeholder in report:
                report = report.replace(placeholder, str(value))
    else:
        report = generators.get(args.template, generate_executive_summary)(data)
    
    # Write output
    output_path = Path(args.output)
    output_path.write_text(report)
    print(f"[+] Report generated: {output_path}")


if __name__ == "__main__":
    main()
