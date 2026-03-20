# Analysis Workflows by Target Type

This document provides step-by-step workflows for analyzing different types of software targets.

---

## Table of Contents

1. [Windows PE Executables](#windows-pe-executables)
2. [Linux ELF Binaries](#linux-elf-binaries)
3. [macOS Mach-O Applications](#macos-mach-o-applications)
4. [Android APK](#android-apk)
5. [iOS IPA](#ios-ipa)
6. [Firmware Images](#firmware-images)
7. [Web Applications](#web-applications)
8. [Database Files](#database-files)

---

## Windows PE Executables

### Phase 1: Initial Static Analysis

```bash
# 1. File identification
file target.exe
python3 -c "import magic; print(magic.from_file('target.exe'))"

# 2. Check for packing
python3 scripts/entropy_scanner.py target.exe
# Or use Detect It Easy (DIE), PEiD

# 3. PE header analysis
python3 scripts/pe_analyzer.py target.exe

# 4. String extraction
strings -n 8 target.exe > strings.txt
python3 scripts/strings_extractor.py target.exe
```

### Phase 2: Import/Export Analysis

```bash
# View imports (dependencies)
python3 -c "
import pefile
pe = pefile.PE('target.exe')
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(f'DLL: {entry.dll.decode()}')
    for func in entry.imports:
        print(f'  {func.name.decode() if func.name else \"ordinal:\" + str(func.ordinal)}')
"

# Look for suspicious imports:
# - VirtualAlloc, VirtualProtect (code injection)
# - CreateRemoteThread, WriteProcessMemory (process injection)
# - InternetOpen, WinInet (network)
# - CreateService, OpenSCManager (persistence)
```

### Phase 3: Deep Static Analysis

```python
# In Ghidra:
# 1. Import and analyze with default settings
# 2. Look for high-entropy sections (possible packing)
# 3. Find entry point
# 4. Analyze strings window for:
#    - URLs, IPs
#    - File paths
#    - Registry keys
#    - Command-line arguments

# In x64dbg (if safe to run):
# 1. Set breakpoints on suspicious APIs
# 2. Trace execution flow
# 3. Dump unpacked memory if packed
```

### Key Windows APIs to Monitor

| Category | APIs |
|----------|------|
| File Operations | CreateFile, ReadFile, WriteFile, DeleteFile |
| Registry | RegOpenKey, RegQueryValue, RegSetValue |
| Process | CreateProcess, OpenProcess, TerminateProcess |
| Memory | VirtualAlloc, VirtualProtect, WriteProcessMemory |
| Network | socket, connect, send, recv, InternetOpen |
| Crypto | CryptEncrypt, CryptDecrypt, BCrypt* |

---

## Linux ELF Binaries

### Phase 1: Initial Analysis

```bash
# 1. Basic file info
file target
readelf -h target        # ELF header
readelf -l target        # Program headers
readelf -S target        # Section headers

# 2. Check dependencies
ldd target
readelf -d target | grep NEEDED

# 3. Dynamic symbols
readelf -s target | grep FUNC

# 4. String extraction
strings -n 8 target > strings.txt

# 5. Entropy scan
python3 scripts/entropy_scanner.py target
```

### Phase 2: Static Disassembly

```bash
# Using objdump
objdump -d target > target.asm
objdump -M intel -d target > target_intel.asm  # Intel syntax

# Using radare2
r2 -A target
[0x00000000]> aaa          # Analyze all
[0x00000000]> afl          # List functions
[0x00000000]> s main       # Go to main
[0x00000000]> pdf          # Print disassembly
[0x00000000]> V            # Visual mode
```

### Phase 3: Dynamic Analysis (Sandboxed)

```bash
# System call tracing
strace -f -o trace.log ./target

# Library call tracing
ltrace -f -o ltrace.log ./target

# GDB debugging
gdb ./target
(gdb) break main
(gdb) run
(gdb) info registers
(gdb) x/10i $pc
```

### Key Linux Artifacts

| Location | Purpose |
|----------|---------|
| /proc/[pid]/maps | Memory layout |
| /proc/[pid]/environ | Environment variables |
| /proc/[pid]/fd/ | Open file descriptors |
| /proc/[pid]/status | Process status |
| ~/.config/ | Config persistence |
| /tmp/ | Temporary files |
| /var/log/ | System logs |

---

## macOS Mach-O Applications

### Phase 1: Initial Analysis

```bash
# 1. File information
file target.app/Contents/MacOS/target
otool -h target           # Mach-O header

# 2. Dependencies
otool -L target           # Linked libraries

# 3. Class/method extraction (Objective-C)
class-dump target
otool -ov target          # Objective-C selectors

# 4. String extraction
strings -n 8 target > strings.txt
```

### Phase 2: Static Analysis

```bash
# Disassembly
otool -tvV target > target.asm  # Disassemble text section

# In Ghidra/Binary Ninja:
# 1. Import Mach-O binary
# 2. Analyze Objective-C/Swift bridges
# 3. Check entitlements:
codesign -d --entitlements :- target.app

# Check signature
codesign -vv target.app
spctl -a target.app
```

### Phase 3: Dynamic Analysis

```bash
# Process monitoring
sudo dtruss -p PID        # DTrace system calls
sudo fs_usage -w -f filesys | grep target

# Network monitoring
sudo lsof -i | grep target
```

---

## Android APK

### Phase 1: Extraction

```bash
# 1. Unzip APK (it's just a ZIP)
unzip target.apk -d target_extracted/

# 2. Disassemble with apktool
apktool d target.apk -o target_smali/

# 3. Decompile with JADX
jadx -d target_java/ target.apk
jadx-gui target.apk       # GUI mode
```

### Phase 2: Manifest Analysis

```bash
# View AndroidManifest.xml
# Look for:
# - Permissions (android.permission.*)
# - Exported components (activity, service, receiver)
# - Intent filters
# - Application entry points

# Using androguard
python3 -c "
from androguard.core.apk import APK
apk = APK('target.apk')
print('Package:', apk.get_package())
print('Permissions:', apk.get_permissions())
print('Main Activity:', apk.get_main_activity())
"
```

### Phase 3: Code Analysis

```java
// Look for in decompiled Java:
// - Hardcoded keys/passwords
// - Insecure random number generation
// - SQL injection vulnerabilities
// - Intent injection issues
// - WebView JavaScript bridges
// - Native library loading (System.loadLibrary)
```

### Phase 4: Dynamic Analysis

```bash
# Install and run
adb install target.apk
adb shell am start -n com.package/.MainActivity

# Frida instrumentation
frida -U com.package -l script.js

# Objection (runtime exploration)
objection -g com.package explore
# android hooking list activities
# android intent launch_activity com.package.Activity
```

### Key Android Components

| Component | Purpose | Analysis Focus |
|-----------|---------|----------------|
| Activity | UI screens | Entry points, exports |
| Service | Background tasks | Persistence, IPC |
| BroadcastReceiver | Event handling | Intent filtering |
| ContentProvider | Data sharing | SQL injection |
| Native (.so) | Native code | JNI analysis |

---

## iOS IPA

### Phase 1: Extraction

```bash
# 1. Unzip IPA
unzip target.ipa -d target_extracted/

# 2. Navigate to Payload/
cd target_extracted/Payload/Target.app/

# 3. Extract classes
class-dump Target
class-dump-z Target         # If obfuscated
```

### Phase 2: Static Analysis

```bash
# List frameworks and libraries
otool -L Target

# Check entitlements
ldid -e Target
codesign -d --entitlements :- Target

# String extraction
strings -n 8 Target > strings.txt

# Plist analysis
plutil -p Info.plist
```

### Phase 3: Dynamic Analysis

Requires jailbroken device or configured developer certificate:

```bash
# Frida setup
# 1. Install Frida server on device
# 2. Connect via USB

frida -U -f com.bundle.id
frida -U com.bundle.id -l script.js

# Objection
objection -g com.bundle.id explore
# ios hooking list classes
# ios hooking search methods viewDidLoad
```

---

## Firmware Images

### Phase 1: Extraction

```bash
# 1. File identification
binwalk firmware.bin

# 2. Automatic extraction
binwalk -e firmware.bin

# 3. Manual carving if needed
dd if=firmware.bin of=extracted.bin bs=1 skip=OFFSET count=SIZE
```

### Phase 2: File System Analysis

```bash
# Once extracted, analyze the file system:
# - Look for /etc/passwd, shadow
# - Web interfaces (www/, html/)
# - Configuration files
# - Shell scripts
# - Binary executables

# Search for interesting files
find _firmware.bin.extracted/ -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.sh" \)
grep -r "password" _firmware.bin.extracted/
grep -r "admin" _firmware.bin.extracted/
```

### Phase 3: Binary Analysis

```bash
# Identify architecture
file extracted_binary
readelf -h extracted_binary  # If ELF

# Cross-architecture emulation with QEMU
qemu-arm extracted_binary    # For ARM binaries
qemu-mips extracted_binary   # For MIPS binaries
```

---

## Web Applications

### Phase 1: Reconnaissance

```bash
# 1. Technology detection
whatweb https://target.com
wappalyzer https://target.com

# 2. Directory enumeration
dirb https://target.com
gobuster dir -u https://target.com -w wordlist.txt

# 3. API endpoint discovery
# Check:
# - /api/
# - /graphql
# - /swagger.json, /api-docs
# - robots.txt
# - sitemap.xml
```

### Phase 2: Client-Side Analysis

```javascript
// In browser DevTools:
// 1. Sources tab - examine JS files
// 2. Look for:
//    - API endpoints in JS
//    - Hardcoded keys
//    - Source maps (.map files)
//    - Framework-specific data (React DevTools, Vue DevTools)

// Download all JS for analysis
curl -s https://target.com | grep -oE 'src="[^"]*\.js"' | cut -d'"' -f2
```

### Phase 3: API Analysis

```bash
# Traffic interception with mitmproxy
mitmproxy --mode reverse:https://target.com

# Or Burp Suite for more features

# Look for:
# - Authentication flows
# - Authorization checks
# - Input validation
# - Error messages (information disclosure)
# - CORS configurations
```

---

## Database Files

### SQLite

```bash
# 1. Schema inspection
sqlite3 database.db ".schema"

# 2. Table listing
sqlite3 database.db ".tables"

# 3. Data export
sqlite3 database.db ".dump" > dump.sql

# 4. Specific queries
sqlite3 database.db "SELECT * FROM users;"
```

### MySQL/MariaDB

```bash
# Schema inspection
mysqldump -d --no-data -u user -p database > schema.sql

# Data analysis
mysql -u user -p -e "SHOW TABLES;" database
mysql -u user -p -e "DESCRIBE users;" database
```

### Analysis Checklist

- [ ] Table relationships (foreign keys)
- [ ] Indexes and constraints
- [ ] Stored procedures/triggers
- [ ] Sensitive data columns
- [ ] Access control patterns
- [ ] Migration compatibility

---

## General Workflow Tips

### Always Start With:
1. File type identification
2. String extraction
3. Entropy analysis (check for packing)
4. Dependency mapping

### Before Dynamic Analysis:
1. Verify target is safe to execute
2. Use isolated environment (VM/container)
3. Have snapshots ready
4. Monitor all network traffic

### Documentation:
1. Timestamp all actions
2. Preserve original artifacts
3. Save command outputs
4. Take screenshots
5. Maintain investigation log
