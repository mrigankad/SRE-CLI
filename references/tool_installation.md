# Tool Installation Guide

This guide covers installation of reverse engineering tools across Windows, Linux, and macOS platforms.

---

## Python Libraries

### Core Analysis Stack

```bash
# Essential binary analysis
pip install pwntools angr capstone keystone-engine unicorn

# Binary format parsing
pip install lief pyelftools pefile macholib python-magic

# Mobile analysis
pip install androguard frida-tools objection

# Network analysis
pip install scapy mitmproxy

# Data processing
pip install yara-python ssdeep

# Tool bindings
pip install r2pipe

# Optional: Ghidra Python bridge
pip install pyghidra
```

### Platform-Specific Notes

**Windows:**
```powershell
# python-magic requires special handling on Windows
pip install python-magic-bin

# For native compilation (some packages)
# Install Visual Studio Build Tools or Visual Studio Community
```

**Linux (Ubuntu/Debian):**
```bash
# System dependencies
sudo apt-get update
sudo apt-get install -y libmagic1 libmagic-dev

# For pwntools
sudo apt-get install -y python3-dev libssl-dev libffi-dev
```

**macOS:**
```bash
# Using Homebrew for dependencies
brew install libmagic

# For capstone/keystone
brew install capstone keystone
```

---

## External Tools

### Ghidra

**What:** NSA's open-source reverse engineering framework with disassembly, decompilation, and scripting.

**Best For:** Full-featured static analysis, C-like decompilation, multi-platform.

**Installation:**

```bash
# Option 1: Direct download
# Download from https://ghidra-sre.org/
# Unzip to desired location

# Option 2: Package managers
# macOS
brew install --cask ghidra

# Arch Linux
yay -S ghidra

# Kali Linux
sudo apt-get install ghidra
```

**Requirements:**
- Java 17+ (OpenJDK recommended)
- 4GB+ RAM (16GB+ recommended)

**Launch:**
```bash
# After installation
ghidraRun  # or
/path/to/ghidra/support/launch.sh
```

---

### Radare2

**What:** Open-source reverse engineering framework with CLI interface.

**Best For:** Command-line automation, scripting, lightweight analysis.

**Installation:**

```bash
# All platforms - Official installer
curl -fsSL https://get.radare.org | bash

# macOS
brew install radare2

# Ubuntu/Debian
sudo apt-get install radare2

# Arch
sudo pacman -S radare2

# Windows (Chocolatey)
choco install radare2

# Windows (pre-built)
# Download from https://github.com/radareorg/radare2/releases
```

**Verify:**
```bash
r2 -v        # Version
r2 -h        # Help
r2 /bin/ls   # Analyze a binary
```

---

### Cutter

**What:** GUI frontend for Radare2 with native Ghidra decompiler integration.

**Best For:** Beginner-friendly GUI for Radare2 features.

**Installation:**

```bash
# Download from https://cutter.re/
# Pre-built binaries for all platforms

# macOS
brew install --cask cutter

# Arch Linux
yay -S cutter
```

---

### x64dbg

**What:** Open-source Windows debugger with user-friendly interface.

**Best For:** Windows-specific debugging, malware analysis.

**Installation:**

Windows only. Download from https://x64dbg.com/

```powershell
# Chocolatey
choco install x64dbg

# Scoop
scoop install x64dbg
```

---

### Binwalk

**What:** Firmware extraction and analysis tool with signature scanning.

**Best For:** Embedded systems, firmware RE, file carving.

**Installation:**

```bash
# Python pip
pip install binwalk

# System dependencies (Linux)
sudo apt-get install liblzma-dev libjpeg-dev zlib1g-dev

# macOS
brew install binwalk

# Full extraction support
# Install sasquatch for squashfs
git clone https://github.com/devttys0/sasquatch
cd sasquatch && make && sudo make install
```

---

### ImHex

**What:** Modern hex editor with pattern language and data visualization.

**Best For:** Hex editing, binary templates, data inspection.

**Installation:**

```bash
# macOS
brew install --cask imhex

# Arch Linux
yay -S imhex

# Windows
# Download from https://imhex.werwolv.net/

# Ubuntu
# Download AppImage from releases
```

---

### Frida

**What:** Dynamic instrumentation toolkit for mobile and desktop.

**Best For:** Runtime analysis, hooking, mobile app testing.

**Installation:**

```bash
# Client tools
pip install frida-tools

# iOS - jailbreak required
# Install Frida server via Cydia

# Android - root or custom build
# Install frida-server binary
adb push frida-server /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"
```

---

### JADX

**What:** Android decompiler with GUI and CLI.

**Best For:** Android APK analysis, Java code recovery.

**Installation:**

```bash
# macOS
brew install jadx

# Download from https://github.com/skylot/jadx/releases
# Pre-built for all platforms
```

---

### APKTool

**What:** Android APK disassembler/reassembler.

**Best For:** Smali code analysis, APK modification.

**Installation:**

```bash
# macOS
brew install apktool

# Linux/Windows
# Download from https://apktool.org/
# Place apktool.jar and wrapper script in PATH
```

---

### Wireshark

**What:** Network protocol analyzer.

**Best For:** Traffic capture, protocol analysis.

**Installation:**

```bash
# macOS
brew install --cask wireshark

# Ubuntu/Debian
sudo apt-get install wireshark

# Windows
choco install wireshark
```

---

### Docker-Based Tools

For consistent environments, use Docker:

```bash
# REMnux (Linux malware analysis)
docker pull remnux/remnux-distro

# Kali Linux
docker pull kalilinux/kali-rolling

# Binary Ninja cloud
docker pull vector35/binaryninja
```

---

## Quick Start Checklist

### Minimal Setup (Python-focused)
```bash
pip install pwntools pefile pyelftools python-magic lief
```

### Standard Setup (Binary analysis)
```bash
# Python
pip install pwntools angr capstone lief pefile pyelftools python-magic r2pipe

# Tools
# Install Ghidra, Radare2, and Binwalk per instructions above
```

### Full Setup (Everything)
```bash
# Python
pip install pwntools angr capstone keystone-engine unicorn lief pefile pyelftools python-magic androguard frida-tools r2pipe yara-python

# Tools
# Install: Ghidra, Radare2, Cutter, Binwalk, ImHex, Frida, JADX
```

---

## Verification

After installation, verify each tool:

```bash
# Python libraries
python3 -c "import pefile, elftools, magic, lief, capstone; print('Core: OK')"
python3 -c "import angr; print('angr: OK')"
python3 -c "import r2pipe; print('r2pipe: OK')"

# External tools
ghidraRun --help
r2 -v
binwalk --version
frida --version
```
