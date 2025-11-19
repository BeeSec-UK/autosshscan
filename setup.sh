#!/bin/bash

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║${NC}   ${YELLOW}AutoSSHScan Setup Script${NC}         ${BLUE}║${NC}"
echo -e "${BLUE}╔════════════════════════════════════════╗${NC}"
echo ""

# Check if Python3 is installed
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[✗]${NC} Python3 is not installed. Please install Python3 first."
    exit 1
fi

echo -e "${GREEN}[✓]${NC} Python3 found: $(python3 --version)"

# Check if pip3 is installed
if ! command -v pip3 &> /dev/null; then
    echo -e "${RED}[✗]${NC} pip3 is not installed. Please install pip3 first."
    exit 1
fi

echo -e "${GREEN}[✓]${NC} pip3 found: $(pip3 --version)"

# Create virtual environment
VENV_DIR="venv"

if [ -d "$VENV_DIR" ]; then
    echo -e "${YELLOW}[!]${NC} Virtual environment already exists at ./$VENV_DIR"
    read -p "Do you want to delete it and create a new one? (y/N): " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        echo -e "${BLUE}[*]${NC} Removing existing virtual environment..."
        rm -rf "$VENV_DIR"
    else
        echo -e "${BLUE}[*]${NC} Using existing virtual environment..."
    fi
fi

if [ ! -d "$VENV_DIR" ]; then
    echo -e "${BLUE}[*]${NC} Creating virtual environment..."
    python3 -m venv "$VENV_DIR"

    if [ $? -ne 0 ]; then
        echo -e "${RED}[✗]${NC} Failed to create virtual environment."
        echo -e "${YELLOW}[!]${NC} You may need to install python3-venv package:"
        echo -e "${YELLOW}    sudo apt install python3-venv${NC}"
        exit 1
    fi

    echo -e "${GREEN}[✓]${NC} Virtual environment created successfully"
fi

# Activate virtual environment
echo -e "${BLUE}[*]${NC} Activating virtual environment..."
source "$VENV_DIR/bin/activate"

if [ $? -ne 0 ]; then
    echo -e "${RED}[✗]${NC} Failed to activate virtual environment."
    exit 1
fi

echo -e "${GREEN}[✓]${NC} Virtual environment activated"

# Upgrade pip
echo -e "${BLUE}[*]${NC} Upgrading pip..."
pip install --upgrade pip --quiet

# Install requirements
if [ -f "requirements.txt" ]; then
    echo -e "${BLUE}[*]${NC} Installing requirements from requirements.txt..."
    pip install -r requirements.txt

    if [ $? -ne 0 ]; then
        echo -e "${RED}[✗]${NC} Failed to install requirements."
        deactivate
        exit 1
    fi

    echo -e "${GREEN}[✓]${NC} All requirements installed successfully"
else
    echo -e "${YELLOW}[!]${NC} requirements.txt not found"
fi

echo ""
echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║${NC}   ${YELLOW}Setup completed successfully!${NC}      ${GREEN}║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
echo ""
echo -e "${BLUE}To activate the virtual environment, run:${NC}"
echo -e "${YELLOW}    source venv/bin/activate${NC}"
echo ""
echo -e "${BLUE}To run autosshscan:${NC}"
echo -e "${YELLOW}    python3 autosshscan.py -i <xml-file-or-directory> -o <output-dir> -t <threads>${NC}"
echo ""
echo -e "${BLUE}To deactivate the virtual environment:${NC}"
echo -e "${YELLOW}    deactivate${NC}"
echo ""

# Deactivate for now
deactivate

