#!/usr/bin/env python3
"""
Extract and categorize strings from binary files.

Usage:
    python strings_extractor.py <file> [--min-length 4] [--output <file>]

Extracts:
- ASCII strings
- Unicode (UTF-16LE) strings
- URL patterns
- File paths
- Registry keys
- IP addresses
- Email addresses
- API keys/credentials patterns
"""

import sys
import re
import json
import argparse
from pathlib import Path
from collections import defaultdict
from typing import List, Dict, Set, Tuple
from dataclasses import dataclass, asdict


@dataclass
class StringMatch:
    """Represents a found string."""
    value: str
    offset: int
    encoding: str
    category: str = "uncategorized"


# Regex patterns for categorization
PATTERNS = {
    "url": re.compile(r'https?://[^\s\x00-\x1f"<>]+', re.IGNORECASE),
    "ipv4": re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'),
    "ipv6": re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'),
    "email": re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
    "windows_path": re.compile(r'[A-Za-z]:\\[^\x00-\x1f"<>|?*]+', re.IGNORECASE),
    "unix_path": re.compile(r'/[a-zA-Z0-9_./-]+'),
    "registry_key": re.compile(r'HKEY_[A-Z_]+\\[A-Za-z0-9_\\]+'),
    "guid": re.compile(r'\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}'),
    "api_key": re.compile(r'(?:api[_-]?key|apikey|token|secret)[\s]*[:=][\s]*["\']?[a-zA-Z0-9_\-]{16,}["\']?', re.IGNORECASE),
    "base64": re.compile(r'[A-Za-z0-9+/]{40,}={0,2}'),
}


def extract_ascii_strings(data: bytes, min_length: int = 4) -> List[Tuple[int, str]]:
    """Extract ASCII strings from binary data."""
    results = []
    current = []
    start_offset = 0
    
    for i, byte in enumerate(data):
        # Printable ASCII or common whitespace
        if 32 <= byte <= 126 or byte in (9, 10, 13):
            if not current:
                start_offset = i
            current.append(chr(byte))
        else:
            if len(current) >= min_length:
                results.append((start_offset, ''.join(current)))
            current = []
    
    # Handle string at end of data
    if len(current) >= min_length:
        results.append((start_offset, ''.join(current)))
    
    return results


def extract_unicode_strings(data: bytes, min_length: int = 4) -> List[Tuple[int, str]]:
    """Extract UTF-16LE strings from binary data."""
    results = []
    current = []
    start_offset = 0
    i = 0
    
    while i < len(data) - 1:
        # Check for UTF-16LE pattern (ASCII char followed by null)
        if 32 <= data[i] <= 126 and data[i + 1] == 0:
            if not current:
                start_offset = i
            current.append(chr(data[i]))
            i += 2
        else:
            if len(current) >= min_length:
                results.append((start_offset, ''.join(current)))
            current = []
            i += 1
    
    if len(current) >= min_length:
        results.append((start_offset, ''.join(current)))
    
    return results


def categorize_string(value: str) -> str:
    """Determine category of string based on patterns."""
    for category, pattern in PATTERNS.items():
        if pattern.search(value):
            return category
    
    # Additional heuristics
    if value.startswith('http'):
        return "url"
    if '.exe' in value.lower() or '.dll' in value.lower():
        return "executable_ref"
    if 'kernel32' in value.lower() or 'ntdll' in value.lower() or 'user32' in value.lower():
        return "system_dll"
    if 'error' in value.lower() or 'fail' in value.lower():
        return "error_message"
    if len(value) > 100:
        return "long_text"
    
    return "general"


def cluster_strings(strings: List[StringMatch]) -> Dict[str, List[StringMatch]]:
    """Group strings by category."""
    clusters = defaultdict(list)
    
    for s in strings:
        clusters[s.category].append(s)
    
    return dict(clusters)


def extract_strings(file_path: Path, min_length: int = 4) -> List[StringMatch]:
    """Extract all strings from file."""
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
    except Exception as e:
        print(f"[ERROR] Cannot read file: {e}")
        return []
    
    print(f"[+] Analyzing: {file_path}")
    print(f"[+] File size: {len(data):,} bytes")
    print(f"[+] Minimum string length: {min_length}")
    print()
    
    strings = []
    
    # Extract ASCII strings
    print("  Extracting ASCII strings...")
    for offset, value in extract_ascii_strings(data, min_length):
        category = categorize_string(value)
        strings.append(StringMatch(value, offset, "ascii", category))
    
    # Extract Unicode strings
    print("  Extracting Unicode strings...")
    for offset, value in extract_unicode_strings(data, min_length):
        category = categorize_string(value)
        strings.append(StringMatch(value, offset, "utf-16le", category))
    
    print(f"[+] Found {len(strings)} strings")
    return strings


def print_report(clusters: Dict[str, List[StringMatch]], top_n: int = 10) -> None:
    """Print categorized string report."""
    print()
    print("=" * 70)
    print("STRING EXTRACTION REPORT")
    print("=" * 70)
    print()
    
    # Summary by category
    print("Summary by Category:")
    print("-" * 40)
    for category, matches in sorted(clusters.items(), key=lambda x: len(x[1]), reverse=True):
        print(f"  {category:20s}: {len(matches):5d} strings")
    print()
    
    # Detailed view for key categories
    priority_categories = ["url", "registry_key", "windows_path", "api_key", "guid", "email", "ipv4"]
    
    for category in priority_categories:
        if category in clusters and clusters[category]:
            matches = clusters[category]
            print(f"\n{category.upper()} ({len(matches)}):")
            print("-" * 70)
            
            # Show unique values
            seen = set()
            for match in matches[:top_n]:
                if match.value not in seen:
                    seen.add(match.value)
                    print(f"  [0x{match.offset:08x}] {match.value[:80]}")
            
            if len(matches) > top_n:
                print(f"  ... and {len(matches) - len(seen)} more unique values")
    
    # Interesting findings
    print("\n" + "=" * 70)
    print("INTERESTING FINDINGS")
    print("=" * 70)
    
    # Check for potential credentials
    credential_categories = ["api_key", "email"]
    cred_count = sum(len(clusters.get(c, [])) for c in credential_categories)
    if cred_count > 0:
        print(f"[!] Found {cred_count} potential credential patterns")
    
    # Check for network indicators
    network_categories = ["url", "ipv4", "ipv6"]
    net_count = sum(len(clusters.get(c, [])) for c in network_categories)
    if net_count > 0:
        print(f"[!] Found {net_count} network indicators")
    
    # Check for system references
    if "system_dll" in clusters:
        print(f"[!] References {len(clusters['system_dll'])} Windows system DLLs")


def main():
    parser = argparse.ArgumentParser(
        description="Extract and categorize strings from binary files"
    )
    parser.add_argument(
        "file",
        help="File to analyze"
    )
    parser.add_argument(
        "--min-length", "-m",
        type=int,
        default=4,
        help="Minimum string length (default: 4)"
    )
    parser.add_argument(
        "--output", "-o",
        help="Save results to JSON file"
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Show top N strings per category (default: 10)"
    )
    
    args = parser.parse_args()
    
    file_path = Path(args.file)
    if not file_path.exists():
        print(f"[ERROR] File not found: {file_path}")
        sys.exit(1)
    
    strings = extract_strings(file_path, args.min_length)
    
    if not strings:
        print("[!] No strings found")
        sys.exit(0)
    
    clusters = cluster_strings(strings)
    print_report(clusters, args.top)
    
    if args.output:
        output_data = {
            "file": str(file_path),
            "total_strings": len(strings),
            "categories": {
                cat: [asdict(s) for s in matches]
                for cat, matches in clusters.items()
            }
        }
        
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=2)
        print(f"\n[+] Results saved to: {args.output}")


if __name__ == "__main__":
    main()
