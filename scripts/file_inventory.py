#!/usr/bin/env python3
"""
Generate comprehensive file inventory with hashes and metadata.

Usage:
    python file_inventory.py <directory> [--output <file>]

Outputs JSON/CSV with:
- File paths (relative)
- Sizes
- MD5, SHA1, SHA256 hashes
- File types (magic numbers)
- Entropy scores
- Timestamps
"""

import os
import sys
import json
import csv
import hashlib
import math
import argparse
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from typing import Dict, List, Any, Optional

# Optional imports with fallbacks
try:
    import magic
    HAVE_MAGIC = True
except ImportError:
    HAVE_MAGIC = False
    print("[!] python-magic not installed. File type detection limited.")
    print("    Install: pip install python-magic-bin (Windows) or python-magic (Linux/Mac)")


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data."""
    if not data:
        return 0.0
    
    entropy = 0.0
    for x in range(256):
        p_x = data.count(bytes([x])) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    
    return entropy


def calculate_hashes(file_path: Path) -> Dict[str, str]:
    """Calculate MD5, SHA1, and SHA256 hashes of a file."""
    hashes = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256()
    }
    
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                for h in hashes.values():
                    h.update(chunk)
        
        return {k: v.hexdigest() for k, v in hashes.items()}
    except Exception as e:
        return {"md5": f"error: {e}", "sha1": "", "sha256": ""}


def get_file_type(file_path: Path) -> str:
    """Determine file type using magic numbers."""
    if not HAVE_MAGIC:
        return "unknown (python-magic not installed)"
    
    try:
        mime = magic.Magic(mime=True)
        file_type = magic.Magic()
        
        mime_type = mime.from_file(str(file_path))
        description = file_type.from_file(str(file_path))
        
        return f"{mime_type} | {description}"
    except Exception as e:
        return f"error: {e}"


def analyze_file(file_path: Path, base_path: Path) -> Dict[str, Any]:
    """Analyze a single file and return metadata."""
    stat = file_path.stat()
    
    # Calculate hashes (only for files < 100MB by default)
    file_size = stat.st_size
    if file_size < 100 * 1024 * 1024:
        hashes = calculate_hashes(file_path)
        
        # Calculate entropy for first 1MB
        try:
            with open(file_path, "rb") as f:
                sample = f.read(1024 * 1024)
                entropy = calculate_entropy(sample)
        except:
            entropy = 0.0
    else:
        hashes = {"md5": "skipped (large file)", "sha1": "", "sha256": ""}
        entropy = 0.0
    
    return {
        "path": str(file_path.relative_to(base_path)),
        "size": file_size,
        "size_human": human_readable_size(file_size),
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "entropy": round(entropy, 4),
        "entropy_note": entropy_note(entropy),
        "file_type": get_file_type(file_path),
        "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "created": datetime.fromtimestamp(stat.st_ctime).isoformat() if hasattr(stat, 'st_ctime') else "N/A"
    }


def human_readable_size(size_bytes: int) -> str:
    """Convert bytes to human readable format."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"


def entropy_note(entropy: float) -> str:
    """Provide interpretation of entropy value."""
    if entropy > 7.5:
        return "HIGH - likely encrypted or compressed"
    elif entropy > 7.0:
        return "ELEVATED - possibly packed or compressed"
    elif entropy < 1.0:
        return "LOW - sparse or repetitive data"
    else:
        return "NORMAL"


def generate_inventory(directory: str, output_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Generate inventory of all files in directory."""
    base_path = Path(directory).resolve()
    
    if not base_path.exists():
        print(f"[ERROR] Directory not found: {base_path}")
        sys.exit(1)
    
    print(f"[+] Scanning: {base_path}")
    print(f"[+] Started: {datetime.now().isoformat()}")
    print()
    
    inventory = []
    stats = defaultdict(int)
    
    for file_path in base_path.rglob("*"):
        if file_path.is_file():
            try:
                info = analyze_file(file_path, base_path)
                inventory.append(info)
                stats["total_files"] += 1
                stats["total_size"] += info["size"]
                
                # Print progress every 100 files
                if stats["total_files"] % 100 == 0:
                    print(f"  Processed {stats['total_files']} files...")
                    
            except Exception as e:
                stats["errors"] += 1
                print(f"  [ERROR] {file_path}: {e}")
    
    print()
    print(f"[+] Complete: {stats['total_files']} files analyzed")
    print(f"[+] Total size: {human_readable_size(stats['total_size'])}")
    if stats["errors"]:
        print(f"[!] Errors: {stats['errors']}")
    
    # Sort by size (largest first)
    inventory.sort(key=lambda x: x["size"], reverse=True)
    
    return inventory


def save_json(inventory: List[Dict[str, Any]], output_file: str) -> None:
    """Save inventory as JSON."""
    with open(output_file, "w") as f:
        json.dump({
            "generated": datetime.now().isoformat(),
            "total_files": len(inventory),
            "files": inventory
        }, f, indent=2)
    print(f"[+] JSON saved: {output_file}")


def save_csv(inventory: List[Dict[str, Any]], output_file: str) -> None:
    """Save inventory as CSV."""
    if not inventory:
        print("[!] No files to save")
        return
    
    with open(output_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=inventory[0].keys())
        writer.writeheader()
        writer.writerows(inventory)
    print(f"[+] CSV saved: {output_file}")


def print_summary(inventory: List[Dict[str, Any]]) -> None:
    """Print summary of inventory."""
    print()
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    
    # File type distribution
    type_counts = defaultdict(int)
    for item in inventory:
        mime = item["file_type"].split(" | ")[0] if " | " in item["file_type"] else "unknown"
        type_counts[mime] += 1
    
    print("\nTop File Types:")
    for mime, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
        print(f"  {count:4d} - {mime}")
    
    # High entropy files (potential encryption/packing)
    high_entropy = [i for i in inventory if i["entropy"] > 7.5]
    if high_entropy:
        print(f"\nHigh Entropy Files ({len(high_entropy)}):")
        for item in high_entropy[:5]:
            print(f"  {item['entropy']:.2f} - {item['path'][:60]}")
    
    # Largest files
    print("\nLargest Files:")
    for item in inventory[:5]:
        print(f"  {item['size_human']:>10} - {item['path'][:50]}")


def main():
    parser = argparse.ArgumentParser(
        description="Generate file inventory with hashes and metadata"
    )
    parser.add_argument(
        "directory",
        help="Directory to inventory"
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file base name (without extension)"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON format"
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Output CSV format"
    )
    
    args = parser.parse_args()
    
    inventory = generate_inventory(args.directory)
    
    if args.output:
        base = args.output
    else:
        base = f"file_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    if args.json or not args.csv:
        save_json(inventory, f"{base}.json")
    
    if args.csv or not args.json:
        save_csv(inventory, f"{base}.csv")
    
    print_summary(inventory)


if __name__ == "__main__":
    main()
