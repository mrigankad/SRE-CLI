#!/usr/bin/env python3
"""
Linux ELF (Executable and Linkable Format) analyzer.

Usage:
    python elf_analyzer.py <file> [--output <file>]

Extracts and analyzes:
- ELF header
- Program headers
- Section headers
- Symbols
- Dynamic section
- Relocations
"""

import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    from elftools.elf.descriptions import (
        describe_e_type, describe_e_machine, describe_e_version,
        describe_ei_class, describe_ei_data, describe_ei_version,
        describe_ei_osabi, describe_p_type, describe_sh_type,
        describe_symbol_type, describe_symbol_bind, describe_dyn_tag
    )
    HAVE_ELFTOOLS = True
except ImportError:
    HAVE_ELFTOOLS = False
    print("[ERROR] pyelftools not installed. Run: pip install pyelftools")
    sys.exit(1)


def analyze_elf_header(elffile: ELFFile) -> Dict[str, Any]:
    """Extract ELF header information."""
    header = elffile.header
    
    return {
        "magic": header['e_ident']['EI_MAG'].hex(),
        "class": describe_ei_class(header['e_ident']['EI_CLASS']),
        "data": describe_ei_data(header['e_ident']['EI_DATA']),
        "version": describe_ei_version(header['e_ident']['EI_VERSION']),
        "os_abi": describe_ei_osabi(header['e_ident']['EI_OSABI']),
        "abi_version": header['e_ident']['EI_ABIVERSION'],
        "type": describe_e_type(header['e_type']),
        "machine": describe_e_machine(header['e_machine']),
        "entry_point": hex(header['e_entry']),
        "program_header_offset": hex(header['e_phoff']),
        "section_header_offset": hex(header['e_shoff']),
        "flags": hex(header['e_flags']),
        "header_size": header['e_ehsize'],
        "program_header_size": header['e_phentsize'],
        "program_header_count": header['e_phnum'],
        "section_header_size": header['e_shentsize'],
        "section_header_count": header['e_shnum'],
        "section_name_string_index": header['e_shstrndx']
    }


def analyze_program_headers(elffile: ELFFile) -> List[Dict[str, Any]]:
    """Extract program header information."""
    headers = []
    
    for segment in elffile.iter_segments():
        header_info = {
            "type": describe_p_type(segment['p_type']),
            "offset": hex(segment['p_offset']),
            "virtual_address": hex(segment['p_vaddr']),
            "physical_address": hex(segment['p_paddr']),
            "file_size": segment['p_filesz'],
            "memory_size": segment['p_memsz'],
            "flags": segment['p_flags'],
            "alignment": segment['p_align']
        }
        
        # Flag interpretation
        flags = []
        if segment['p_flags'] & 0x1:
            flags.append("X")  # Execute
        if segment['p_flags'] & 0x2:
            flags.append("W")  # Write
        if segment['p_flags'] & 0x4:
            flags.append("R")  # Read
        header_info["flag_meaning"] = ''.join(flags) if flags else "None"
        
        headers.append(header_info)
    
    return headers


def analyze_section_headers(elffile: ELFFile) -> List[Dict[str, Any]]:
    """Extract section header information."""
    sections = []
    
    for section in elffile.iter_sections():
        section_info = {
            "name": section.name,
            "type": describe_sh_type(section['sh_type']),
            "flags": hex(section['sh_flags']),
            "address": hex(section['sh_addr']),
            "offset": hex(section['sh_offset']),
            "size": section['sh_size'],
            "link": section['sh_link'],
            "info": section['sh_info'],
            "alignment": section['sh_addralign'],
            "entry_size": section['sh_entsize']
        }
        
        # Flag interpretation
        flags = []
        flag_map = {
            0x1: "WRITE",
            0x2: "ALLOC",
            0x4: "EXECINSTR",
            0x10: "MERGE",
            0x20: "STRINGS",
            0x40: "INFO_LINK",
            0x80: "LINK_ORDER",
            0x100: "OS_NONCONFORMING",
            0x200: "GROUP",
            0x400: "TLS"
        }
        for flag, name in flag_map.items():
            if section['sh_flags'] & flag:
                flags.append(name)
        section_info["flag_meaning"] = flags
        
        # Calculate entropy for loadable sections
        if section['sh_flags'] & 0x2:  # ALLOC
            try:
                data = section.data()
                if data:
                    import math
                    entropy = 0.0
                    for x in range(256):
                        p_x = data.count(bytes([x])) / len(data)
                        if p_x > 0:
                            entropy += -p_x * math.log2(p_x)
                    section_info["entropy"] = round(entropy, 4)
            except:
                pass
        
        sections.append(section_info)
    
    return sections


def analyze_symbols(elffile: ELFFile) -> Dict[str, List[Dict[str, Any]]]:
    """Extract symbol table information."""
    symbols = {
        "functions": [],
        "objects": [],
        "sections": [],
        "files": [],
        "other": []
    }
    
    for section in elffile.iter_sections():
        if isinstance(section, SymbolTableSection):
            for symbol in section.iter_symbols():
                symbol_info = {
                    "name": symbol.name,
                    "value": hex(symbol['st_value']),
                    "size": symbol['st_size'],
                    "type": describe_symbol_type(symbol['st_info']['type']),
                    "binding": describe_symbol_bind(symbol['st_info']['bind']),
                    "visibility": symbol['st_other']['visibility'],
                    "section_index": symbol['st_shndx']
                }
                
                # Categorize
                sym_type = symbol['st_info']['type']
                if sym_type == 'STT_FUNC':
                    symbols["functions"].append(symbol_info)
                elif sym_type == 'STT_OBJECT':
                    symbols["objects"].append(symbol_info)
                elif sym_type == 'STT_SECTION':
                    symbols["sections"].append(symbol_info)
                elif sym_type == 'STT_FILE':
                    symbols["files"].append(symbol_info)
                else:
                    symbols["other"].append(symbol_info)
    
    return symbols


def analyze_dynamic_section(elffile: ELFFile) -> Dict[str, Any]:
    """Extract dynamic section information."""
    dynamic = {
        "needed_libraries": [],
        "symbol_table": None,
        "string_table": None,
        "hash_table": None,
        "relocation_tables": [],
        "init_functions": [],
        "fini_functions": [],
        "entries": []
    }
    
    for section in elffile.iter_sections():
        if section.header['sh_type'] == 'SHT_DYNAMIC':
            for tag in section.iter_tags():
                entry = {
                    "tag": tag.entry.d_tag,
                    "value": tag.entry.d_val,
                    "description": describe_dyn_tag(tag.entry.d_tag)
                }
                
                if tag.entry.d_tag == 'DT_NEEDED':
                    entry["library"] = tag.needed
                    dynamic["needed_libraries"].append(tag.needed)
                elif tag.entry.d_tag == 'DT_SONAME':
                    entry["soname"] = tag.soname
                    dynamic["soname"] = tag.soname
                elif tag.entry.d_tag == 'DT_RPATH':
                    entry["rpath"] = tag.rpath
                    dynamic["rpath"] = tag.rpath
                elif tag.entry.d_tag == 'DT_RUNPATH':
                    entry["runpath"] = tag.runpath
                    dynamic["runpath"] = tag.runpath
                elif tag.entry.d_tag in ['DT_INIT', 'DT_INIT_ARRAY']:
                    dynamic["init_functions"].append(hex(tag.entry.d_val))
                elif tag.entry.d_tag in ['DT_FINI', 'DT_FINI_ARRAY']:
                    dynamic["fini_functions"].append(hex(tag.entry.d_val))
                
                dynamic["entries"].append(entry)
    
    return dynamic


def analyze_notes(elffile: ELFFile) -> List[Dict[str, Any]]:
    """Extract note sections (build IDs, etc.)."""
    notes = []
    
    for section in elffile.iter_sections():
        if section.header['sh_type'] == 'SHT_NOTE':
            for note in section.iter_notes():
                notes.append({
                    "section": section.name,
                    "name": note['n_name'],
                    "type": note['n_type'],
                    "description": note['n_desc']
                })
    
    return notes


def analyze_elf(file_path: Path) -> Dict[str, Any]:
    """Comprehensive ELF analysis."""
    try:
        with open(file_path, 'rb') as f:
            elffile = ELFFile(f)
            
            result = {
                "file": str(file_path),
                "analysis_timestamp": datetime.now().isoformat(),
                "elf_header": analyze_elf_header(elffile),
                "program_headers": analyze_program_headers(elffile),
                "section_headers": analyze_section_headers(elffile),
                "symbols": analyze_symbols(elffile),
                "dynamic": analyze_dynamic_section(elffile),
                "notes": analyze_notes(elffile)
            }
            
            return result
    except Exception as e:
        return {"error": f"Failed to parse ELF: {e}"}


def print_report(analysis: Dict[str, Any]) -> None:
    """Print formatted analysis report."""
    if "error" in analysis:
        print(f"[ERROR] {analysis['error']}")
        return
    
    print("=" * 60)
    print("ELF ANALYSIS REPORT")
    print("=" * 60)
    print(f"File: {analysis['file']}")
    print(f"Analysis Time: {analysis['analysis_timestamp']}")
    print()
    
    # ELF Header
    header = analysis['elf_header']
    print("ELF Header:")
    print(f"  Class: {header['class']}")
    print(f"  Data: {header['data']}")
    print(f"  OS/ABI: {header['os_abi']}")
    print(f"  Type: {header['type']}")
    print(f"  Machine: {header['machine']}")
    print(f"  Entry Point: {header['entry_point']}")
    print()
    
    # Program Headers
    ph = analysis['program_headers']
    print(f"Program Headers ({len(ph)}):")
    print(f"{'Type':<15} {'Offset':<12} {'Virt Addr':<12} {'Phys Addr':<12} {'Size':<8} {'Flags'}")
    print("-" * 80)
    for seg in ph:
        print(f"{seg['type']:<15} {seg['offset']:<12} {seg['virtual_address']:<12} "
              f"{seg['physical_address']:<12} {seg['file_size']:<8} {seg['flag_meaning']}")
    print()
    
    # Section Headers
    sh = analysis['section_headers']
    print(f"Section Headers ({len(sh)}):")
    print(f"{'Name':<20} {'Type':<15} {'Address':<12} {'Size':<8} {'Entropy':<8} {'Flags'}")
    print("-" * 90)
    for sec in sh[:15]:  # Limit output
        entropy = f"{sec.get('entropy', 'N/A'):.2f}" if sec.get('entropy') else "N/A"
        flags = ','.join(sec['flag_meaning'][:2]) if sec['flag_meaning'] else "None"
        print(f"{sec['name']:<20} {sec['type']:<15} {sec['address']:<12} "
              f"{sec['size']:<8} {entropy:<8} {flags}")
    if len(sh) > 15:
        print(f"  ... and {len(sh) - 15} more sections")
    print()
    
    # Dynamic Section
    dyn = analysis['dynamic']
    if dyn['needed_libraries']:
        print(f"Dependencies ({len(dyn['needed_libraries'])}):")
        for lib in dyn['needed_libraries']:
            print(f"  - {lib}")
    
    if 'rpath' in dyn:
        print(f"\nRPATH: {dyn['rpath']}")
    if 'runpath' in dyn:
        print(f"RUNPATH: {dyn['runpath']}")
    print()
    
    # Symbols
    sym = analysis['symbols']
    print(f"Symbols:")
    print(f"  Functions: {len(sym['functions'])}")
    print(f"  Objects: {len(sym['objects'])}")
    print(f"  Sections: {len(sym['sections'])}")
    print(f"  Files: {len(sym['files'])}")
    print(f"  Other: {len(sym['other'])}")
    
    if sym['functions'][:5]:
        print("\n  Sample Functions:")
        for func in sym['functions'][:5]:
            print(f"    {func['value']} {func['name']}")
    
    # Notes
    if analysis['notes']:
        print(f"\nNotes ({len(analysis['notes'])}):")
        for note in analysis['notes']:
            print(f"  [{note['section']}] {note['name']}: {note['description'][:50]}...")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Linux ELF files"
    )
    parser.add_argument(
        "file",
        help="ELF file to analyze"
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
    
    analysis = analyze_elf(file_path)
    print_report(analysis)
    
    if args.output:
        with open(args.output, "w") as f:
            json.dump(analysis, f, indent=2)
        print(f"\n[+] Full analysis saved to: {args.output}")


if __name__ == "__main__":
    main()
