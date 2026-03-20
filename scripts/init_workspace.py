#!/usr/bin/env python3
"""
Initialize a standardized reverse engineering workspace.

Usage:
    python init_workspace.py [base_path]

If base_path is not provided, uses ./reverse_engineering_workspace
"""

import os
import sys
import argparse
from pathlib import Path
from datetime import datetime


WORKSPACE_STRUCTURE = {
    "input": "Original artifacts - READ ONLY",
    "copies": "Working copies for analysis",
    "extracted": "Unpacked/extracted contents",
    "strings": "Extracted strings and metadata",
    "traffic": "Network captures and API logs",
    "screenshots": "Visual documentation",
    "notes": "Investigation log and notes",
    "scripts": "Automation scripts",
    "reports": "Generated analysis reports",
    "artifacts": "Intermediate findings",
    "timelines": "Event sequences and timelines"
}


def create_workspace(base_path: str) -> dict:
    """Create the workspace directory structure."""
    base = Path(base_path).resolve()
    results = {"created": [], "existing": [], "errors": []}
    
    print(f"[+] Initializing workspace at: {base}")
    print(f"[+] Timestamp: {datetime.now().isoformat()}")
    print()
    
    for dir_name, description in WORKSPACE_STRUCTURE.items():
        dir_path = base / dir_name
        try:
            if dir_path.exists():
                results["existing"].append(dir_name)
                print(f"  [ EXISTS ] {dir_name:15} - {description}")
            else:
                dir_path.mkdir(parents=True, exist_ok=True)
                # Create a .gitkeep file to preserve empty directories
                (dir_path / ".gitkeep").touch()
                results["created"].append(dir_name)
                print(f"  [ CREATE ] {dir_name:15} - {description}")
        except Exception as e:
            results["errors"].append((dir_name, str(e)))
            print(f"  [ ERROR  ] {dir_name:15} - {e}")
    
    # Create README in base directory
    readme_content = f"""# Reverse Engineering Workspace

Created: {datetime.now().isoformat()}

## Directory Structure

"""
    for dir_name, description in WORKSPACE_STRUCTURE.items():
        readme_content += f"- **{dir_name}/** - {description}\n"
    
    readme_content += """
## Investigation Log

Track your analysis steps in `notes/investigation_log.md`

## Safety Guidelines

1. Keep originals in `input/` untouched
2. Work only with copies in `copies/`
3. Document all findings
4. Maintain chain of custody for evidence
"""
    
    try:
        readme_path = base / "README.md"
        readme_path.write_text(readme_content)
        print(f"\n[+] Created {readme_path}")
    except Exception as e:
        print(f"\n[!] Error creating README: {e}")
    
    return results


def create_log_template(base_path: str) -> None:
    """Create an investigation log template."""
    log_template = f"""# Investigation Log

**Started:** {datetime.now().isoformat()}
**Analyst:** 
**Target:** 
**Authorization:** 

---

## Log Entries

### {datetime.now().strftime("%Y-%m-%d %H:%M")} - Investigation Started
- **Action:** Workspace initialized
- **Tool:** init_workspace.py
- **Findings:** Workspace structure created
- **Confidence:** High
- **Next Step:** File inventory generation

---

## Template Entry

### TIMESTAMP - ACTION NAME
- **Action:** What was done
- **Tool:** Tool/script used
- **Findings:** What was discovered
- **Interpretation:** What it means
- **Confidence:** High/Medium/Low
- **Next Step:** What follows

---

## Open Questions

1. 
2. 
3. 

## Risk Notes

- 

"""
    
    notes_dir = Path(base_path) / "notes"
    notes_dir.mkdir(parents=True, exist_ok=True)
    log_path = notes_dir / "investigation_log.md"
    
    if not log_path.exists():
        log_path.write_text(log_template)
        print(f"[+] Created {log_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Initialize reverse engineering workspace"
    )
    parser.add_argument(
        "base_path",
        nargs="?",
        default="./reverse_engineering_workspace",
        help="Base path for workspace (default: ./reverse_engineering_workspace)"
    )
    parser.add_argument(
        "--git",
        action="store_true",
        help="Initialize git repository in workspace"
    )
    
    args = parser.parse_args()
    
    results = create_workspace(args.base_path)
    create_log_template(args.base_path)
    
    if args.git:
        gitignore_content = """# Sensitive artifacts
input/
copies/
extracted/
traffic/
*.exe
*.dll
*.bin
*.so
*.dylib

# Large files
*.pcap
*.pcapng
*.mem
*.dump

# IDE
.vscode/
.idea/
*.swp
*.swo

# OS
.DS_Store
Thumbs.db
"""
        gitignore_path = Path(args.base_path) / ".gitignore"
        gitignore_path.write_text(gitignore_content)
        print(f"[+] Created {gitignore_path}")
    
    print()
    print("=" * 50)
    print(f"SUMMARY: {len(results['created'])} created, {len(results['existing'])} existing")
    if results['errors']:
        print(f"ERRORS: {len(results['errors'])}")
    print("=" * 50)
    print(f"\nWorkspace ready at: {Path(args.base_path).resolve()}")
    print("\nNext steps:")
    print("  1. Copy target artifacts to input/")
    print("  2. Run file_inventory.py")
    print("  3. Begin analysis")


if __name__ == "__main__":
    main()
