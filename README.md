# 🕵️‍♀️ SRE-CLI - Software Reverse Engineering Companion

<p align="center">
  <img src="assets/Mascot.png" alt="SRE-CLI Mascot" width="300" />
</p>

A comprehensive Claude skill for authorized software reverse engineering, binary analysis, and program comprehension.

> **⚠️ LEGAL NOTICE**: This tool is designed for authorized analysis only. Use only on software you own, have explicit permission to analyze, or are authorized to inspect for security, interoperability, migration, or debugging purposes.

---

## 📖 Overview

**SRE-CLI** (Software Reverse Engineering CLI) transforms Claude into an expert reverse engineering assistant. It provides structured workflows, automated analysis scripts, and comprehensive documentation for understanding software systems end-to-end.

### 🌟 Key Features

- 🔒 **Ethics-First Design** - Built-in authorization verification and refusal of harmful requests
- 🐍 **Python Automation** - 7 production-grade analysis scripts
- 📊 **Multi-Format Support** - PE, ELF, Mach-O, APK, IPA, Firmware, Web Apps
- 📁 **Workspace Management** - Standardized directory structure for investigations
- 📝 **Report Generation** - Automated standardized reports
- 🔧 **Tool Integration** - Guides for Ghidra, Radare2, Binary Ninja, Frida, and more

---

## ⚙️ SRE-CLI Workflow Architecture

```mermaid
graph TD
    A[User Request] --> B{Ethics Check}
    B -->|Unauthorized| C[Refuse & Alert]
    B -->|Authorized| D[Target Classification]
    D --> E[Workspace Setup]
    E --> F[Run Initial Analysis Scripts]
    F --> G[Deep Investigation & Analysis]
    G --> H[Final Report & Deliverables]
    
    subgraph Analysis Phase
    F
    G
    end
```

---

## 🚀 Quick Start

### Installation

1. **Copy the skill to your Claude skills directory:**

```bash
# Option 1: User-level (available globally)
cp -r reverse-engineer ~/.config/agents/skills/

# Option 2: Project-level (current project only)
cp -r reverse-engineer ./.agents/skills/
```

2. **Install Python dependencies:**

```bash
pip install pefile pyelftools python-magic lief capstone angr pwntools
```

3. **Start analyzing:**

Ask Claude: *"Analyze this binary for me"* or *"Help me understand this executable"*

---

## 💻 Usage

### Starting an Investigation

When you provide a target to Claude with this skill enabled, the following interaction cycle occurs:

```mermaid
sequenceDiagram
    participant U as User
    participant C as Claude (SRE-CLI)
    participant S as Scripts
    participant T as Target Binary

    U->>C: "Help me understand this executable"
    C->>U: Verify Authorization
    U->>C: "Yes, I am authorized"
    C->>T: Classify Target Type
    C->>S: Run `init_workspace.py`
    S-->>C: Workspace Created
    C->>S: Run Analysis Scripts (e.g., `pe_analyzer.py`)
    S->>T: Extract data/strings
    T-->>S: Raw Data
    S-->>C: Parsed Intelligence
    C->>U: Generate & Present Final Report
```

### Example Session

```
User: I have this old Windows application from my company that I need to migrate. 
      Can you help me understand how it works?

Claude: I'll help you analyze this Windows executable for migration purposes.
        First, let me verify - you have authorization from your company to 
        analyze this internal application, correct?

User: Yes, this is our internal tool and I need to document it for migration.

Claude: [Sets up workspace, runs analysis scripts, provides findings]

        ## Target Classification
        - Type: Windows PE Executable (32-bit)
        - Size: 2.3 MB
        - Packed: No (UPX signature not detected)
        - Compiler: Likely MSVC (based on section names)

        ## Key Findings
        - Connects to internal API at https://api.company.local/
        - Stores config in HKLM\Software\Company\Product
        - Uses SQL Server (seen in connection strings)
```

---

## 📁 Workspace Structure

SRE-CLI creates a standardized workspace for every investigation.

```mermaid
graph LR
    WS[reverse_engineering_workspace/] --> IN[input/ <br> Read-only Artifacts]
    WS --> CP[copies/ <br> Working Copies]
    WS --> EX[extracted/ <br> Unpacked Contents]
    WS --> ST[strings/ <br> Extractions]
    WS --> TR[traffic/ <br> Net Captures]
    WS --> RP[reports/ <br> Generated Reports]
    WS --> SC[scripts/ <br> Automations]
```

---

## 🛠️ Included Scripts

| Script | Purpose | Example Usage |
|--------|---------|---------------|
| `init_workspace.py` | Create workspace | `python init_workspace.py ./case_001` |
| `file_inventory.py` | Inventory with hashes | `python file_inventory.py ./input/` |
| `pe_analyzer.py` | Windows PE analysis | `python pe_analyzer.py target.exe` |
| `elf_analyzer.py` | Linux ELF analysis | `python elf_analyzer.py /bin/ls` |
| `entropy_scanner.py` | Detect packing | `python entropy_scanner.py target.exe` |
| `strings_extractor.py` | Extract strings | `python strings_extractor.py target.exe` |
| `report_generator.py` | Generate reports | `python report_generator.py -t final_report` |

---

## 🎯 Supported Targets & Workflows

Below is a breakdown of supported formats and how they are typically analyzed by the CLI.

```mermaid
mindmap
  root((Targets))
    Binaries
      Windows PE
        Header analysis
        Import/Export extraction
        Disassembly
      Linux ELF
        Dynamic dependencies
        Symbol analysis
      macOS Mach-O
        Framework dependencies
        Class dumping
    Mobile
      Android APK
        Manifest analysis
        Smali/Java decompilation
      iOS IPA
        Binary analysis
        Runtime hooking
    Other
      Firmware
        Signature scanning
        Emulation
      Web Apps
        API mapping
```

---

## 🧰 Tool Recommendations

### Essential Tools
| Tool | Purpose | Cost |
|------|---------|------|
| **Ghidra** | Disassembly, decompilation | Free (NSA) |
| **Radare2** | Command-line analysis | Free (OSS) |
| **Cutter** | GUI for Radare2 | Free (OSS) |
| **x64dbg** | Windows debugging | Free (OSS) |
| **Binwalk** | Firmware extraction | Free (OSS) |
| **ImHex** | Hex editor | Free (OSS) |

### Optional Commercial Tools
| Tool | Purpose |
|------|---------|
| **IDA Pro** | Professional disassembly/decompilation |
| **Binary Ninja** | Modern reverse engineering platform |

See [references/tool_installation.md](reverse-engineer/references/tool_installation.md) for installation instructions.

---

## ⚖️ Ethical Guidelines

```mermaid
graph TD
    A[Is it authorized?] -->|Yes| B[Do you own it or have permission?]
    B -->|Yes| C[Is it for security, migration, or interoperability?]
    C -->|Yes| D[✅ Permitted Use]
    
    A -->|No| E[❌ Prohibited Use]
    B -->|No| E
    C -->|No| E
```

### ✅ Permitted Uses
- Software you own or developed
- Internal company applications (with permission)
- Legacy systems authorized for migration
- Security assessments (with proper scope)
- Interoperability research
- Malware analysis for defensive purposes

### ❌ Prohibited Uses
- Cracking licenses, DRM, or activation systems
- Bypassing authentication or access controls
- Malware development or improvement
- Credential theft
- Data exfiltration
- Violating terms of service

---

## 📦 Python Dependencies

**Core Libraries:** `pefile`, `pyelftools`, `python-magic`, `lief`, `capstone`, `keystone-engine`, `unicorn`, `angr`, `pwntools`
**Mobile & Network:** `androguard`, `frida-tools`, `scapy`, `mitmproxy`
**Data Processing:** `yara-python`, `ssdeep`

---

## 🤝 Contributing & License

This is a Claude skill designed to be extended. 
- **New Scripts**: Add Python scripts to `scripts/`
- **New Workflows**: Document target-specific workflows in `references/`

Provided for explicitly authorized reverse engineering and educational purposes. Ensure compliance with all applicable laws and regulations.

---

*SRE-CLI - Understanding software, one byte at a time.*
