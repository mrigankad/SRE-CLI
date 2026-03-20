# Report Templates

Standardized templates for reverse engineering deliverables.

---

## Executive Summary Template

```markdown
# Executive Summary

**Analysis Date:** YYYY-MM-DD  
**Analyst:** [Name]  
**Target:** [Software/Component Name]  
**Version:** [If known]  
**Authorization:** [Scope and authorization details]

---

## Overview

[1-2 paragraph summary of what the software does]

## Technology Stack

| Aspect | Finding | Confidence |
|--------|---------|------------|
| Platform | [Windows/Linux/macOS/Mobile/Web] | High/Medium/Low |
| Language | [C/C++/C#/Java/Python/...] | High/Medium/Low |
| Architecture | [x86/x64/ARM/MIPS] | High/Medium/Low |
| Framework | [If identified] | High/Medium/Low |
| Compiler | [If identified] | High/Medium/Low |

## Key Findings

### Critical (If any)
- [Security issues, major risks]

### Important
- [Architecture insights]
- [Integration points]
- [Data flows]

### Informational
- [Interesting but non-critical observations]

## Gaps and Limitations

- [What could not be analyzed and why]
- [Packing/encryption limitations]
- [Missing artifacts]

## Recommendations

1. [Migration approach if applicable]
2. [Security improvements if applicable]
3. [Further analysis needed]
```

---

## Artifact Inventory Template

```markdown
# Artifact Inventory

**Generated:** YYYY-MM-DD HH:MM  
**Total Files:** [Count]  
**Total Size:** [Size]

---

## File Listing

| Path | Size | Type | MD5 | SHA256 | Entropy | Notes |
|------|------|------|-----|--------|---------|-------|
| [path] | [size] | [mime] | [md5] | [sha256] | [entropy] | [notes] |

## By Type

### Executables
- [List]

### Libraries
- [List]

### Configuration Files
- [List]

### Resources/Assets
- [List]

## High Entropy Files (>7.5)

| File | Entropy | Likely Cause |
|------|---------|--------------|
| [file] | [value] | [Packed/Encrypted/Compressed] |

## Checksums Summary

```
MD5 (overall):    [hash]
SHA1 (overall):   [hash]
SHA256 (overall): [hash]
```
```

---

## Architecture Reconstruction Template

```markdown
# Architecture Reconstruction

## Component Overview

```
[ASCII or description of component diagram]
```

## Modules/Services

| Module | Purpose | Interfaces | Dependencies |
|--------|---------|------------|--------------|
| [Name] | [Description] | [APIs/Files/Network] | [Other modules] |

## Data Flow

### Input Flows
1. [Source] → [Component] → [Destination]

### Internal Flows
1. [Component A] → [Component B] via [mechanism]

### Output Flows
1. [Source] → [Destination]

## External Integrations

| Service/Protocol | Purpose | Data Exchanged | Authentication |
|------------------|---------|----------------|----------------|
| [Name] | [Description] | [Data types] | [Method] |

## Database Schema (If applicable)

| Table | Purpose | Key Columns | Relationships |
|-------|---------|-------------|---------------|
| [table] | [description] | [columns] | [FKs] |

## Configuration Dependencies

- [Environment variables required]
- [Registry keys used]
- [Configuration files expected]
- [Network endpoints]
```

---

## Behavior Notes Template

```markdown
# Behavior Analysis

## Startup Flow

```
1. [Entry point]
2. [Initialization steps]
3. [Configuration loading]
4. [Service startup]
```

## Authentication Flow (If applicable)

```
1. [Credential input]
2. [Validation process]
3. [Token/session generation]
4. [Authorization checks]
```

## Feature Execution Flow

### [Feature Name]
```
1. [Trigger]
2. [Processing steps]
3. [Data modification]
4. [Output/Result]
```

## Data Persistence

### Storage Locations
| Data Type | Location | Format | Encryption |
|-----------|----------|--------|------------|
| [Type] | [Path] | [Format] | [Yes/No/Unknown] |

### Registry Usage (Windows)
| Hive | Key | Purpose |
|------|-----|---------|
| [HKLM/HKCU] | [Path] | [Description] |

## Error Handling

- [Observed error patterns]
- [Logging locations]
- [User feedback mechanisms]

## Network Behavior

| Protocol | Endpoint | Purpose | Data |
|----------|----------|---------|------|
| [HTTP/HTTPS/TCP] | [host:port] | [Description] | [Data types] |
```

---

## Investigation Log Template

```markdown
# Investigation Log

**Case/Project:** [Name]  
**Started:** YYYY-MM-DD HH:MM  
**Analyst:** [Name]

---

## Entry Template

### [YYYY-MM-DD HH:MM] - [Action Name]

**Action:** [What was done]

**Tool:** [Tool/script used]

**Evidence:** [Files, data, outputs]

**Findings:**
- [Observation 1]
- [Observation 2]

**Interpretation:** [What this means]

**Confidence:** High/Medium/Low

**Next Step:** [What follows]

---

## Actual Entries

### 2026-03-20 14:30 - Initial Assessment

**Action:** File inventory and type identification

**Tool:** file_inventory.py, file command

**Evidence:** file_inventory_20260320_1430.json

**Findings:**
- Target is Windows PE executable (32-bit)
- File size: 2.3 MB
- High entropy in .rsrc section (compressed resources)
- Packed with UPX (identified via signature)

**Interpretation:** Binary is packed for size reduction. Will need unpacking for full static analysis.

**Confidence:** High

**Next Step:** Unpack with UPX or use dynamic analysis

---

### 2026-03-20 15:15 - String Extraction

**Action:** Extracted and analyzed strings

**Tool:** strings_extractor.py

**Evidence:** strings_extracted.txt, strings_clustered.json

**Findings:**
- Found URLs: https://api.example.com/v1/
- Found registry keys: SOFTWARE\\Vendor\\Product
- Found file paths: C:\\ProgramData\\Vendor\\
- Found API endpoints: /auth/login, /data/sync

**Interpretation:** Application communicates with cloud API, stores data in ProgramData, uses registry for configuration.

**Confidence:** High

**Next Step:** Analyze API communication protocol

---

## Open Questions

1. [What is unknown]
2. [What needs validation]

## Blockers

- [What's preventing progress]

## Hypotheses to Test

1. [Hypothesis] → [Test approach]
```

---

## Final Report Template

```markdown
# Reverse Engineering Report

**Title:** Analysis of [Software Name]  
**Date:** YYYY-MM-DD  
**Analyst:** [Name]  
**Classification:** Internal/Confidential/Public  
**Authorization:** [Reference to authorization]

---

## 1. Executive Summary

[Brief overview of findings]

## 2. Scope and Objectives

- **Scope:** [What was analyzed]
- **Objectives:** [Goals of analysis]
- **Limitations:** [Constraints]

## 3. Methodology

### Tools Used
- [List of tools]

### Approach
- [Analysis methodology]

## 4. Findings

### 4.1 Architecture
[Architecture description]

### 4.2 Dependencies
[External dependencies]

### 4.3 Data Flows
[Data movement description]

### 4.4 Security Observations
[Any security-relevant findings]

## 5. Artifacts

### 5.1 Files Analyzed
[File listing]

### 5.2 IOCs (If applicable)
- **Hashes:** [List]
- **Network:** [Endpoints]
- **Registry:** [Keys]
- **Files:** [Paths]

## 6. Recommendations

### 6.1 Migration
[If migration was goal]

### 6.2 Security
[If security review]

### 6.3 Further Analysis
[What else could be done]

## 7. Appendices

### A. Raw Data
[Links to raw outputs]

### B. Scripts Used
[Automation scripts]

### C. Timeline
[Analysis timeline]

---

**End of Report**
```

---

## JSON Schema for Machine-Readable Output

```json
{
  "report_version": "1.0",
  "generated": "2026-03-20T14:30:00Z",
  "target": {
    "name": "",
    "version": "",
    "path": ""
  },
  "analyst": "",
  "authorization": "",
  "summary": {
    "description": "",
    "platform": "",
    "architecture": "",
    "language": "",
    "confidence": ""
  },
  "artifacts": [
    {
      "path": "",
      "hash_md5": "",
      "hash_sha256": "",
      "size": 0,
      "type": ""
    }
  ],
  "findings": [
    {
      "category": "",
      "severity": "",
      "description": "",
      "evidence": "",
      "confidence": ""
    }
  ],
  "timeline": [
    {
      "timestamp": "",
      "action": "",
      "tool": "",
      "findings": ""
    }
  ]
}
```
