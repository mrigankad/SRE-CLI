#!/usr/bin/env python3
"""
Scan files for high-entropy sections indicating packing or encryption.

Usage:
    python entropy_scanner.py <file> [--block-size 256]

Outputs sections with entropy above threshold (default 7.0).
"""

import sys
import math
import argparse
from pathlib import Path
from typing import List, Tuple, Dict
import json


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data (0-8 bits per byte)."""
    if not data:
        return 0.0
    
    entropy = 0.0
    data_len = len(data)
    
    # Count occurrences of each byte value
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1
    
    # Calculate entropy
    for count in byte_counts:
        if count > 0:
            p_x = count / data_len
            entropy -= p_x * math.log2(p_x)
    
    return entropy


def scan_file_entropy(
    file_path: Path,
    block_size: int = 256,
    threshold: float = 7.0,
    overlap: bool = False
) -> List[Dict]:
    """
    Scan file for high-entropy sections.
    
    Args:
        file_path: Path to file to scan
        block_size: Size of blocks to analyze
        threshold: Entropy threshold (0-8)
        overlap: Whether to use overlapping blocks
        
    Returns:
        List of high-entropy sections
    """
    results = []
    
    try:
        with open(file_path, "rb") as f:
            data = f.read()
    except Exception as e:
        print(f"[ERROR] Cannot read file: {e}")
        return results
    
    file_size = len(data)
    step = block_size // 2 if overlap else block_size
    
    print(f"[+] Scanning {file_path.name}")
    print(f"[+] File size: {file_size:,} bytes")
    print(f"[+] Block size: {block_size} bytes")
    print(f"[+] Threshold: {threshold}")
    print()
    
    high_entropy_sections = []
    i = 0
    
    while i < file_size:
        block = data[i:i + block_size]
        if len(block) < block_size // 2:  # Skip partial final blocks
            break
            
        entropy = calculate_entropy(block)
        
        if entropy >= threshold:
            section = {
                "offset": i,
                "offset_hex": f"0x{i:08x}",
                "size": len(block),
                "entropy": round(entropy, 4),
                "data_sample": block[:32].hex()
            }
            high_entropy_sections.append(section)
        
        i += step
    
    return high_entropy_sections


def analyze_results(sections: List[Dict], file_size: int) -> Dict:
    """Analyze high-entropy sections."""
    if not sections:
        return {"status": "normal", "coverage": 0}
    
    # Calculate coverage
    total_high_entropy = sum(s["size"] for s in sections)
    coverage = (total_high_entropy / file_size) * 100
    
    # Find contiguous regions
    contiguous = []
    current_start = sections[0]["offset"]
    current_end = sections[0]["offset"] + sections[0]["size"]
    current_max_entropy = sections[0]["entropy"]
    
    for section in sections[1:]:
        if section["offset"] <= current_end + 256:  # Within 256 bytes
            current_end = section["offset"] + section["size"]
            current_max_entropy = max(current_max_entropy, section["entropy"])
        else:
            contiguous.append({
                "start": current_start,
                "start_hex": f"0x{current_start:08x}",
                "end": current_end,
                "end_hex": f"0x{current_end:08x}",
                "size": current_end - current_start,
                "max_entropy": current_max_entropy
            })
            current_start = section["offset"]
            current_end = section["offset"] + section["size"]
            current_max_entropy = section["entropy"]
    
    contiguous.append({
        "start": current_start,
        "start_hex": f"0x{current_start:08x}",
        "end": current_end,
        "end_hex": f"0x{current_end:08x}",
        "size": current_end - current_start,
        "max_entropy": current_max_entropy
    })
    
    return {
        "status": "suspicious" if coverage > 30 else "elevated",
        "coverage_percent": round(coverage, 2),
        "total_sections": len(sections),
        "contiguous_regions": len(contiguous),
        "regions": contiguous
    }


def print_report(sections: List[Dict], analysis: Dict, file_path: Path):
    """Print formatted report."""
    print("=" * 60)
    print("ENTROPY ANALYSIS REPORT")
    print("=" * 60)
    print()
    
    if not sections:
        print("[✓] No high-entropy sections detected.")
        print("    File appears to be normal/unpacked.")
        return
    
    print(f"[!] High-entropy sections found: {len(sections)}")
    print(f"[!] Coverage: {analysis['coverage_percent']}% of file")
    print(f"[!] Status: {analysis['status'].upper()}")
    print()
    
    if analysis['coverage_percent'] > 30:
        print("INDICATIONS:")
        print("  - File may be packed/compressed (UPX, MPRESS, etc.)")
        print("  - File may be encrypted")
        print("  - Normal for compressed resources (.rsrc sections)")
        print()
    
    print("Contiguous High-Entropy Regions:")
    print("-" * 60)
    print(f"{'Start':>12} {'End':>12} {'Size':>10} {'Max Entropy':>12}")
    print("-" * 60)
    
    for region in analysis['regions']:
        print(f"{region['start_hex']:>12} {region['end_hex']:>12} "
              f"{region['size']:>10,} {region['max_entropy']:>12.4f}")
    
    print()
    print("Top 10 Highest Entropy Blocks:")
    print("-" * 60)
    
    top_sections = sorted(sections, key=lambda x: x['entropy'], reverse=True)[:10]
    print(f"{'Offset':>12} {'Entropy':>10} {'Data Sample (hex)'}")
    print("-" * 60)
    
    for section in top_sections:
        print(f"{section['offset_hex']:>12} {section['entropy']:>10.4f} "
              f"{section['data_sample'][:48]}...")


def main():
    parser = argparse.ArgumentParser(
        description="Scan files for high-entropy sections"
    )
    parser.add_argument(
        "file",
        help="File to scan"
    )
    parser.add_argument(
        "--block-size", "-b",
        type=int,
        default=256,
        help="Block size for entropy calculation (default: 256)"
    )
    parser.add_argument(
        "--threshold", "-t",
        type=float,
        default=7.0,
        help="Entropy threshold 0-8 (default: 7.0)"
    )
    parser.add_argument(
        "--overlap",
        action="store_true",
        help="Use overlapping blocks for smoother results"
    )
    parser.add_argument(
        "--output", "-o",
        help="Save results to JSON file"
    )
    
    args = parser.parse_args()
    
    file_path = Path(args.file)
    if not file_path.exists():
        print(f"[ERROR] File not found: {file_path}")
        sys.exit(1)
    
    sections = scan_file_entropy(
        file_path,
        block_size=args.block_size,
        threshold=args.threshold,
        overlap=args.overlap
    )
    
    file_size = file_path.stat().st_size
    analysis = analyze_results(sections, file_size)
    
    print_report(sections, analysis, file_path)
    
    if args.output:
        output_data = {
            "file": str(file_path),
            "file_size": file_size,
            "scan_parameters": {
                "block_size": args.block_size,
                "threshold": args.threshold,
                "overlap": args.overlap
            },
            "analysis": analysis,
            "high_entropy_sections": sections
        }
        
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=2)
        print()
        print(f"[+] Results saved to: {args.output}")


if __name__ == "__main__":
    main()
