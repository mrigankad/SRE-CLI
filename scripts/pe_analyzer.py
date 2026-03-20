#!/usr/bin/env python3
"""
Windows PE (Portable Executable) analyzer.

Usage:
    python pe_analyzer.py <file> [--output <file>]

Extracts and analyzes:
- DOS/PE headers
- Sections
- Imports/Exports
- Resources
- Certificates
- Version info
"""

import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

try:
    import pefile
    import peutils
    HAVE_PEFILE = True
except ImportError:
    HAVE_PEFILE = False
    print("[ERROR] pefile not installed. Run: pip install pefile")
    sys.exit(1)


def analyze_dos_header(pe: pefile.PE) -> Dict[str, Any]:
    """Extract DOS header information."""
    dos_header = pe.DOS_HEADER
    return {
        "magic": hex(dos_header.e_magic),
        "magic_text": "MZ" if dos_header.e_magic == 0x5A4D else "Invalid",
        "bytes_on_last_page": dos_header.e_cblp,
        "pages_in_file": dos_header.e_cp,
        "relocation_count": dos_header.e_crlc,
        "header_size_paragraphs": dos_header.e_cparhdr,
        "minimum_allocation": dos_header.e_minalloc,
        "maximum_allocation": dos_header.e_maxalloc,
        "initial_ss": hex(dos_header.e_ss),
        "initial_sp": hex(dos_header.e_sp),
        "checksum": hex(dos_header.e_csum),
        "initial_ip": hex(dos_header.e_ip),
        "initial_cs": hex(dos_header.e_cs),
        "relocation_table_address": hex(dos_header.e_lfarlc),
        "overlay_number": dos_header.e_ovno,
        "pe_header_offset": hex(dos_header.e_lfanew)
    }


def analyze_pe_header(pe: pefile.PE) -> Dict[str, Any]:
    """Extract PE header information."""
    file_header = pe.FILE_HEADER
    optional_header = pe.OPTIONAL_HEADER
    
    # Machine type mapping
    machine_types = {
        0x14c: "i386",
        0x8664: "AMD64",
        0xaa64: "ARM64",
        0x1c0: "ARM",
        0xebc: "EFI",
    }
    
    # Characteristics flags
    characteristics = []
    char_flags = {
        0x0001: "RELOCS_STRIPPED",
        0x0002: "EXECUTABLE_IMAGE",
        0x0200: "DEBUG_STRIPPED",
        0x2000: "DLL",
    }
    
    for flag, name in char_flags.items():
        if file_header.Characteristics & flag:
            characteristics.append(name)
    
    return {
        "machine": {
            "value": hex(file_header.Machine),
            "type": machine_types.get(file_header.Machine, "Unknown")
        },
        "timestamp": datetime.fromtimestamp(file_header.TimeDateStamp).isoformat(),
        "symbol_table_offset": hex(file_header.PointerToSymbolTable),
        "number_of_symbols": file_header.NumberOfSymbols,
        "optional_header_size": file_header.SizeOfOptionalHeader,
        "characteristics": characteristics,
        "optional_header": {
            "magic": hex(optional_header.Magic),
            "is_32bit": optional_header.Magic == 0x10b,
            "is_64bit": optional_header.Magic == 0x20b,
            "linker_version": f"{optional_header.MajorLinkerVersion}.{optional_header.MinorLinkerVersion}",
            "code_size": optional_header.SizeOfCode,
            "initialized_data_size": optional_header.SizeOfInitializedData,
            "uninitialized_data_size": optional_header.SizeOfUninitializedData,
            "entry_point": hex(optional_header.AddressOfEntryPoint),
            "base_of_code": hex(optional_header.BaseOfCode),
            "image_base": hex(optional_header.ImageBase),
            "section_alignment": optional_header.SectionAlignment,
            "file_alignment": optional_header.FileAlignment,
            "os_version": f"{optional_header.MajorOperatingSystemVersion}.{optional_header.MinorOperatingSystemVersion}",
            "image_version": f"{optional_header.MajorImageVersion}.{optional_header.MinorImageVersion}",
            "subsystem_version": f"{optional_header.MajorSubsystemVersion}.{optional_header.MinorSubsystemVersion}",
            "size_of_image": optional_header.SizeOfImage,
            "size_of_headers": optional_header.SizeOfHeaders,
            "checksum": hex(optional_header.CheckSum),
            "subsystem": get_subsystem_name(optional_header.Subsystem),
            "dll_characteristics": parse_dll_characteristics(optional_header.DllCharacteristics),
            "stack_reserve": getattr(optional_header, 'SizeOfStackReserve', 'N/A'),
            "stack_commit": getattr(optional_header, 'SizeOfStackCommit', 'N/A'),
            "heap_reserve": getattr(optional_header, 'SizeOfHeapReserve', 'N/A'),
            "heap_commit": getattr(optional_header, 'SizeOfHeapCommit', 'N/A'),
        }
    }


def get_subsystem_name(subsystem: int) -> str:
    """Get subsystem name from value."""
    subsystems = {
        0: "UNKNOWN",
        1: "NATIVE",
        2: "WINDOWS_GUI",
        3: "WINDOWS_CUI",
        5: "OS2_CUI",
        7: "POSIX_CUI",
        9: "WINDOWS_CE_GUI",
        10: "EFI_APPLICATION",
        11: "EFI_BOOT_SERVICE_DRIVER",
        12: "EFI_RUNTIME_DRIVER",
        13: "EFI_ROM",
        14: "XBOX",
        16: "WINDOWS_BOOT_APPLICATION",
    }
    return subsystems.get(subsystem, f"UNKNOWN_{subsystem}")


def parse_dll_characteristics(chars: int) -> List[str]:
    """Parse DLL characteristics flags."""
    flags = {
        0x0040: "DYNAMIC_BASE",      # ASLR
        0x0100: "NX_COMPAT",         # DEP
        0x0400: "NO_SEH",
        0x1000: "GUARD_CF",          # Control Flow Guard
        0x8000: "TERMINAL_SERVER_AWARE",
    }
    return [name for flag, name in flags.items() if chars & flag]


def analyze_sections(pe: pefile.PE) -> List[Dict[str, Any]]:
    """Extract section information."""
    sections = []
    
    for section in pe.sections:
        name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
        
        # Characteristics interpretation
        characteristics = []
        if section.Characteristics & 0x20000000:
            characteristics.append("EXECUTE")
        if section.Characteristics & 0x40000000:
            characteristics.append("READ")
        if section.Characteristics & 0x80000000:
            characteristics.append("WRITE")
        if section.Characteristics & 0x00000020:
            characteristics.append("CODE")
        if section.Characteristics & 0x00000040:
            characteristics.append("INITIALIZED_DATA")
        if section.Characteristics & 0x00000080:
            characteristics.append("UNINITIALIZED_DATA")
        
        sections.append({
            "name": name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_address": hex(section.PointerToRawData),
            "raw_size": section.SizeOfRawData,
            "characteristics": characteristics,
            "entropy": round(section.get_entropy(), 4) if hasattr(section, 'get_entropy') else None
        })
    
    return sections


def analyze_imports(pe: pefile.PE) -> Dict[str, List[Dict[str, Any]]]:
    """Extract import table."""
    imports = {}
    
    if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        return imports
    
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode('utf-8', errors='ignore')
        functions = []
        
        for func in entry.imports:
            func_info = {
                "address": hex(func.address) if func.address else None,
                "ordinal": func.ordinal if func.ordinal else None,
            }
            
            if func.name:
                func_info["name"] = func.name.decode('utf-8', errors='ignore')
            else:
                func_info["name"] = f"Ordinal_{func.ordinal}"
            
            functions.append(func_info)
        
        imports[dll_name] = functions
    
    return imports


def analyze_exports(pe: pefile.PE) -> List[Dict[str, Any]]:
    """Extract export table."""
    exports = []
    
    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        return exports
    
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        export_info = {
            "ordinal": exp.ordinal,
            "address": hex(pe.OPTIONAL_HEADER.ImageBase + exp.address) if exp.address else None,
        }
        
        if exp.name:
            export_info["name"] = exp.name.decode('utf-8', errors='ignore')
        else:
            export_info["name"] = f"Ordinal_{exp.ordinal}"
        
        exports.append(export_info)
    
    return exports


def analyze_resources(pe: pefile.PE) -> List[Dict[str, Any]]:
    """Extract resource directory entries."""
    resources = []
    
    if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        return resources
    
    resource_types = {
        1: "CURSOR",
        2: "BITMAP",
        3: "ICON",
        4: "MENU",
        5: "DIALOG",
        6: "STRING",
        7: "FONTDIR",
        8: "FONT",
        9: "ACCELERATOR",
        10: "RCDATA",
        11: "MESSAGETABLE",
        12: "GROUP_CURSOR",
        14: "GROUP_ICON",
        16: "VERSION",
        19: "PLUGPLAY",
        20: "VXD",
        21: "ANICURSOR",
        22: "ANIICON",
        23: "HTML",
        24: "MANIFEST",
    }
    
    def process_resource_entry(entry, rva):
        if hasattr(entry, 'directory'):
            for e in entry.directory.entries:
                process_resource_entry(e, rva)
        else:
            if hasattr(entry, 'data'):
                data = entry.data
                lang = data.lang if hasattr(data, 'lang') else None
                sublang = data.sublang if hasattr(data, 'sublang') else None
                
                resources.append({
                    "type_id": entry.id if hasattr(entry, 'id') else None,
                    "type_name": resource_types.get(entry.id, "UNKNOWN") if hasattr(entry, 'id') else None,
                    "size": data.struct.Size,
                    "rva": hex(data.struct.OffsetToData),
                    "lang": lang,
                    "sublang": sublang
                })
    
    try:
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            process_resource_entry(entry, pe.OPTIONAL_HEADER.DataDirectory[2].VirtualAddress)
    except Exception as e:
        resources.append({"error": str(e)})
    
    return resources


def analyze_version_info(pe: pefile.PE) -> Optional[Dict[str, Any]]:
    """Extract version information."""
    version_info = {}
    
    if not hasattr(pe, 'VS_VERSIONINFO'):
        return None
    
    try:
        for entry in pe.VS_VERSIONINFO:
            if hasattr(entry, 'StringTable'):
                for st in entry.StringTable:
                    for key, value in st.entries.items():
                        version_info[key] = value
    except Exception as e:
        version_info["error"] = str(e)
    
    return version_info if version_info else None


def detect_packer(pe: pefile.PE) -> List[str]:
    """Detect packer using signatures."""
    packers = []
    
    try:
        # Load PEiD signatures if available
        signatures = peutils.SignatureDatabase()
        matches = signatures.match_all(pe, ep_only=True)
        if matches:
            packers.extend(matches)
    except:
        pass
    
    # Check entropy of sections
    for section in pe.sections:
        entropy = section.get_entropy() if hasattr(section, 'get_entropy') else 0
        if entropy > 7.5:
            name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
            packers.append(f"High entropy in {name} ({entropy:.2f}) - possible packing")
    
    return packers


def analyze_pe(file_path: Path) -> Dict[str, Any]:
    """Comprehensive PE analysis."""
    try:
        pe = pefile.PE(str(file_path))
    except Exception as e:
        return {"error": f"Failed to parse PE: {e}"}
    
    result = {
        "file": str(file_path),
        "analysis_timestamp": datetime.now().isoformat(),
        "dos_header": analyze_dos_header(pe),
        "pe_header": analyze_pe_header(pe),
        "sections": analyze_sections(pe),
        "imports": analyze_imports(pe),
        "exports": analyze_exports(pe),
        "resources": analyze_resources(pe),
        "version_info": analyze_version_info(pe),
        "packer_detection": detect_packer(pe),
        "tls_callbacks": len(pe.DIRECTORY_ENTRY_TLS) if hasattr(pe, 'DIRECTORY_ENTRY_TLS') else 0,
        "debug_entries": len(pe.DIRECTORY_ENTRY_DEBUG) if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG') else 0,
    }
    
    pe.close()
    return result


def print_report(analysis: Dict[str, Any]) -> None:
    """Print formatted analysis report."""
    if "error" in analysis:
        print(f"[ERROR] {analysis['error']}")
        return
    
    print("=" * 60)
    print("PE ANALYSIS REPORT")
    print("=" * 60)
    print(f"File: {analysis['file']}")
    print(f"Analysis Time: {analysis['analysis_timestamp']}")
    print()
    
    # Headers
    print("DOS Header:")
    dos = analysis['dos_header']
    print(f"  Magic: {dos['magic']} ({dos['magic_text']})")
    print(f"  PE Header Offset: {dos['pe_header_offset']}")
    print()
    
    print("PE Header:")
    pe = analysis['pe_header']
    opt = pe['optional_header']
    print(f"  Machine: {pe['machine']['type']} ({pe['machine']['value']})")
    print(f"  Timestamp: {pe['timestamp']}")
    print(f"  Subsystem: {opt['subsystem']}")
    print(f"  Entry Point: {opt['entry_point']}")
    print(f"  Image Base: {opt['image_base']}")
    print(f"  Characteristics: {', '.join(pe['characteristics'])}")
    print(f"  DLL Characteristics: {', '.join(opt['dll_characteristics']) or 'None'}")
    print()
    
    # Security features
    print("Security Features:")
    security = opt['dll_characteristics']
    if security:
        for feature in security:
            print(f"  [+] {feature}")
    else:
        print("  [!] No modern security features enabled")
    print()
    
    # Sections
    print(f"Sections ({len(analysis['sections'])}):")
    print(f"{'Name':<10} {'Virtual':<12} {'Raw':<12} {'Entropy':<8} {'Characteristics'}")
    print("-" * 70)
    for sec in analysis['sections']:
        chars = ', '.join(sec['characteristics'])
        entropy = f"{sec['entropy']:.2f}" if sec['entropy'] else "N/A"
        print(f"{sec['name']:<10} {sec['virtual_size']:<12,} {sec['raw_size']:<12,} {entropy:<8} {chars}")
    print()
    
    # Imports
    if analysis['imports']:
        print(f"Imports ({len(analysis['imports'])} DLLs):")
        for dll, funcs in list(analysis['imports'].items())[:5]:
            print(f"  {dll}:")
            for func in funcs[:5]:
                name = func.get('name', f"Ordinal_{func.get('ordinal', '?')}")
                print(f"    - {name}")
            if len(funcs) > 5:
                print(f"    ... and {len(funcs) - 5} more")
        if len(analysis['imports']) > 5:
            print(f"  ... and {len(analysis['imports']) - 5} more DLLs")
    else:
        print("No imports (possibly packed)")
    print()
    
    # Packer detection
    if analysis['packer_detection']:
        print("Packer Detection:")
        for detection in analysis['packer_detection']:
            print(f"  [!] {detection}")
    else:
        print("Packer Detection: No signatures matched")
    print()
    
    # Version info
    if analysis['version_info'] and 'error' not in analysis['version_info']:
        print("Version Information:")
        for key, value in analysis['version_info'].items():
            print(f"  {key}: {value}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Windows PE files"
    )
    parser.add_argument(
        "file",
        help="PE file to analyze"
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
    
    analysis = analyze_pe(file_path)
    print_report(analysis)
    
    if args.output:
        with open(args.output, "w") as f:
            json.dump(analysis, f, indent=2)
        print(f"\n[+] Full analysis saved to: {args.output}")


if __name__ == "__main__":
    main()
