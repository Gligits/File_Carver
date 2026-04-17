#!/bin/bash

# ─────────────────────────────────────────────────────────────────────────────
# FileCarver Installer
# This script installs filecarver as a system-wide command on Kali Linux.
# It handles everything automatically — permissions, symlinks, dependencies.
# Run it once with: sudo bash install.sh
# After that, just type: filecarver
# ─────────────────────────────────────────────────────────────────────────────

# ── Colors ───────────────────────────────────────────────────────────────────
BEIGE='\033[38;5;223m'
BEIGE_ACCENT='\033[38;5;216m'
BOLD_WHITE='\033[1;37m'
DIM_WHITE='\033[0;37m'
RED='\033[1;31m'
YELLOW='\033[1;33m'
BLUE='\033[1;34m'
RESET='\033[0m'

# ── Banner ────────────────────────────────────────────────────────────────────
clear
echo -e "${BEIGE}"
echo "███████╗██╗██╗     ███████╗ ██████╗ █████╗ ██████╗ ██╗   ██╗███████╗██████╗"
echo "██╔════╝██║██║     ██╔════╝██╔════╝██╔══██╗██╔══██╗██║   ██║██╔════╝██╔══██╗"
echo "█████╗  ██║██║     █████╗  ██║     ███████║██████╔╝██║   ██║█████╗  ██████╔╝"
echo "██╔══╝  ██║██║     ██╔══╝  ██║     ██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝  ██╔══██╗"
echo "██║     ██║███████╗███████╗╚██████╗██║  ██║██║  ██║ ╚████╔╝ ███████╗██║  ██║"
echo "╚═╝     ╚═╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═╝"
echo -e "${RESET}"
echo -e "${BOLD_WHITE}        [ FileCarver Installer                  ]${RESET}"
echo -e "${DIM_WHITE}        [ Setting up your system ...              ]${RESET}"
echo ""

# ── Check running as root ─────────────────────────────────────────────────────
# Everything this script does (installing to /usr/local/bin, pip install)
# requires root privileges. We check here and exit cleanly if not root
# rather than letting random commands fail halfway through.
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}  [!] Please run as root: sudo bash install.sh${RESET}"
    exit 1
fi

echo -e "${BEIGE}  [+] Running as root — OK${RESET}"

# ── Check Python3 is available ────────────────────────────────────────────────
echo -e "${BLUE}  [*] Checking Python3...${RESET}"
if ! command -v python3 &> /dev/null; then
    echo -e "${YELLOW}  [!] Python3 not found. Installing...${RESET}"
    apt-get install python3 -y
else
    PYTHON_VERSION=$(python3 --version)
    echo -e "${BEIGE}  [+] Found $PYTHON_VERSION${RESET}"
fi

# ── Install Pillow ────────────────────────────────────────────────────────────
# Pillow is required for validate.py to verify recovered image files.
# --break-system-packages is required on Kali (Debian 12 base) which
# blocks global pip installs by default.
echo -e "${BLUE}  [*] Installing Pillow...${RESET}"
pip install Pillow --break-system-packages -q
if [ $? -eq 0 ]; then
    echo -e "${BEIGE}  [+] Pillow installed successfully${RESET}"
else
    echo -e "${RED}  [!] Pillow installation failed - validate.py may not work${RESET}"
fi

# ── Get the absolute path to carver.py ───────────────────────────────────────
# dirname $0 gives us the directory where install.sh lives.
# We resolve it to an absolute path so the symlink works from anywhere
# regardless of where the user runs the installer from.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CARVER_PATH="$SCRIPT_DIR/src/carver.py"

# ── Check carver.py exists ────────────────────────────────────────────────────
echo -e "${BLUE}  [*] Locating carver.py...${RESET}"
if [ ! -f "$CARVER_PATH" ]; then
    echo -e "${RED}  [!] carver.py not found at: $CARVER_PATH${RESET}"
    echo -e "${RED}  [!] Make sure you run install.sh from inside the fileCarver folder${RESET}"
    exit 1
fi
echo -e "${BEIGE}  [+] Found carver.py at: $CARVER_PATH${RESET}"

# ── Make carver.py executable ─────────────────────────────────────────────────
# This sets the execute permission bit so Linux will allow running it
# directly as a command rather than needing 'python3' in front of it.
echo -e "${BLUE}  [*] Setting permissions...${RESET}"
chmod +x "$CARVER_PATH"
echo -e "${BEIGE}  [+] Permissions set${RESET}"

# ── Add Python shebang if not present ────────────────────────────────────────
# The shebang line at the top of a script tells Linux which interpreter
# to use when the file is executed directly.
# Without it typing 'filecarver' would fail even with chmod +x.
# We check if it's already there before adding it to avoid duplicates.
FIRST_LINE=$(head -1 "$CARVER_PATH")
if [[ "$FIRST_LINE" != "#!/usr/bin/env python3" ]]; then
    echo -e "${BLUE}  [*] Adding Python shebang to carver.py...${RESET}"
    sed -i '1s/^/#!/usr/bin\/env python3\n/' "$CARVER_PATH"
    echo -e "${BEIGE}  [+] Shebang added${RESET}"
else
    echo -e "${BEIGE}  [+] Shebang already present${RESET}"
fi

# ── Remove old symlink if it exists ──────────────────────────────────────────
# If the user runs the installer twice we clean up the old symlink first
# to avoid a 'file already exists' error.
if [ -L /usr/local/bin/filecarver ]; then
    echo -e "${YELLOW}  [!] Removing old symlink...${RESET}"
    rm /usr/local/bin/filecarver
fi

# ── Create the symlink ────────────────────────────────────────────────────────
# A symlink at /usr/local/bin/filecarver points to our carver.py.
# /usr/local/bin is in the system PATH so typing 'filecarver' in any
# terminal from any directory will find and run our script instantly.
echo -e "${BLUE}  [*] Creating system command...${RESET}"
ln -s "$CARVER_PATH" /usr/local/bin/filecarver
if [ $? -eq 0 ]; then
    echo -e "${BEIGE}  [+] Symlink created: /usr/local/bin/filecarver -> $CARVER_PATH${RESET}"
else
    echo -e "${RED}  [!] Failed to create symlink${RESET}"
    exit 1
fi

# ── Create required directories if missing ───────────────────────────────────
# Ensure the project folder structure exists even on a fresh clone.
echo -e "${BLUE}  [*] Setting up project directories...${RESET}"
mkdir -p "$SCRIPT_DIR/data"
mkdir -p "$SCRIPT_DIR/output"
echo -e "${BEIGE}  [+] Directories ready${RESET}"

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BEIGE}  ✔  Installation complete!${RESET}"
echo ""
echo -e "${BOLD_WHITE}  You can now launch the tool from anywhere by typing:${RESET}"
echo ""
echo -e "${BEIGE_ACCENT}        filecarver${RESET}"
echo ""
echo -e "${DIM_WHITE}  To uninstall, run:${RESET}"
echo -e "${YELLOW}        sudo rm /usr/local/bin/filecarver${RESET}"
echo ""


