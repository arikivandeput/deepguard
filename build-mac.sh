#!/bin/bash

#===============================================================================
# DeepGuard - macOS Build Script
#
# High-level function:
#   Builds a distributable macOS installer (DMG) for DeepGuard application
#   with optional Apple notarization for Gatekeeper approval.
#
# Disclaimer:
#   No warranties for correct function. Use at your own risk.
#
# Last-modified date: 2026-01-27 [YYYY-MM-DD]
#
# Operating systems: macOS
#
# Written by: Peter van de Put
#
# Variable names are uppercased if the variable is read-only or if it is an
# external variable.
#===============================================================================

set -o errexit  # abort on nonzero exitstatus
set -o nounset  # abort on unbound variable
set -o pipefail # don't hide errors within pipes

#-------------------------------------------------------------------------------
# Global variables
#-------------------------------------------------------------------------------
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly APP_NAME="DeepGuard"
readonly DIST_DIR="${SCRIPT_DIR}/dist"
readonly ENV_FILE="${SCRIPT_DIR}/.env.build"

#-------------------------------------------------------------------------------
# Function: usage
# Description: Displays usage information
# Input: None
# Output: Usage text to stdout
# Called by: main (when -h or --help is passed)
#-------------------------------------------------------------------------------
function usage() {
    cat << EOF
DeepGuard macOS Build Script

Usage: $(basename "$0") [OPTIONS]

Options:
    -h, --help       Show this help message
    -c, --clean      Clean build artifacts before building
    -d, --dmg        Build DMG installer (default)
    -z, --zip        Build ZIP archive instead of DMG
    -a, --all        Build both DMG and ZIP
    -n, --notarize   Enable Apple notarization (requires credentials)
    -s, --skip-notarize  Skip notarization even if credentials are set
    --setup          Interactive setup for notarization credentials

Description:
    This script builds a distributable macOS application for DeepGuard.
    The output will be placed in the 'dist' directory.

Notarization:
    To notarize your app for distribution outside the App Store, you need:
    1. An Apple Developer account
    2. A Developer ID Application certificate installed
    3. The following environment variables or .env.build file:
       - APPLE_ID: Your Apple ID email
       - APPLE_APP_SPECIFIC_PASSWORD: App-specific password
       - APPLE_TEAM_ID: Your Apple Developer Team ID

    To create an app-specific password:
    1. Go to https://appleid.apple.com
    2. Sign in > Security > App-Specific Passwords
    3. Generate a password for "DeepGuard"

    Run './build-mac.sh --setup' to configure credentials interactively.

Examples:
    $(basename "$0")              # Build DMG without notarization
    $(basename "$0") --notarize   # Build and notarize DMG
    $(basename "$0") --clean -n   # Clean, build, and notarize
    $(basename "$0") --setup      # Setup notarization credentials

EOF
}

#-------------------------------------------------------------------------------
# Function: log_info
# Description: Logs an info message
# Input: Message string
# Output: Formatted message to stdout
# Called by: Various functions
#-------------------------------------------------------------------------------
function log_info() {
    local message="$1"
    echo "[INFO] ${message}"
}

#-------------------------------------------------------------------------------
# Function: log_success
# Description: Logs a success message
# Input: Message string
# Output: Formatted message to stdout
# Called by: Various functions
#-------------------------------------------------------------------------------
function log_success() {
    local message="$1"
    echo "[SUCCESS] ${message}"
}

#-------------------------------------------------------------------------------
# Function: log_error
# Description: Logs an error message
# Input: Message string
# Output: Formatted message to stderr
# Called by: Various functions
#-------------------------------------------------------------------------------
function log_error() {
    local message="$1"
    echo "[ERROR] ${message}" >&2
}

#-------------------------------------------------------------------------------
# Function: log_warning
# Description: Logs a warning message
# Input: Message string
# Output: Formatted message to stdout
# Called by: Various functions
#-------------------------------------------------------------------------------
function log_warning() {
    local message="$1"
    echo "[WARNING] ${message}"
}

#-------------------------------------------------------------------------------
# Function: setup_credentials
# Description: Interactive setup for notarization credentials
# Input: None
# Output: Creates .env.build file with credentials
# Called by: main (when --setup is passed)
#-------------------------------------------------------------------------------
function setup_credentials() {
    echo ""
    echo "=========================================="
    echo "  DeepGuard Notarization Setup"
    echo "=========================================="
    echo ""
    echo "This will create a .env.build file with your Apple credentials."
    echo "These credentials are used for notarizing the app."
    echo ""
    echo "You will need:"
    echo "  1. Your Apple ID email"
    echo "  2. An app-specific password (from https://appleid.apple.com)"
    echo "  3. Your Apple Developer Team ID"
    echo ""

    read -p "Do you want to continue? (y/n): " confirm
    if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
        echo "Setup cancelled."
        exit 0
    fi

    echo ""
    read -p "Apple ID (email): " apple_id
    read -s -p "App-Specific Password: " apple_password
    echo ""
    read -p "Team ID: " team_id

    # Write to .env.build
    cat > "${ENV_FILE}" << EOF
# DeepGuard Build Credentials
# Generated on $(date)
# DO NOT COMMIT THIS FILE TO VERSION CONTROL

APPLE_ID=${apple_id}
APPLE_APP_SPECIFIC_PASSWORD=${apple_password}
APPLE_TEAM_ID=${team_id}
EOF

    chmod 600 "${ENV_FILE}"

    echo ""
    log_success "Credentials saved to .env.build"
    log_warning "Make sure .env.build is in your .gitignore!"
    echo ""

    # Add to gitignore if not already there
    if [[ -f "${SCRIPT_DIR}/.gitignore" ]]; then
        if ! grep -q "\.env\.build" "${SCRIPT_DIR}/.gitignore"; then
            echo ".env.build" >> "${SCRIPT_DIR}/.gitignore"
            log_info "Added .env.build to .gitignore"
        fi
    fi
}

#-------------------------------------------------------------------------------
# Function: load_credentials
# Description: Loads credentials from .env.build file
# Input: None
# Output: Sets environment variables
# Called by: main
#-------------------------------------------------------------------------------
function load_credentials() {
    if [[ -f "${ENV_FILE}" ]]; then
        log_info "Loading credentials from .env.build..."
        set -o allexport
        source "${ENV_FILE}"
        set +o allexport
    fi
}

#-------------------------------------------------------------------------------
# Function: check_dependencies
# Description: Checks if required dependencies are installed
# Input: None
# Output: Error messages if dependencies are missing
# Called by: main
#-------------------------------------------------------------------------------
function check_dependencies() {
    log_info "Checking dependencies..."

    if ! command -v node &> /dev/null; then
        log_error "Node.js is not installed. Please install Node.js first."
        exit 1
    fi

    if ! command -v npm &> /dev/null; then
        log_error "npm is not installed. Please install npm first."
        exit 1
    fi

    log_info "Node.js version: $(node --version)"
    log_info "npm version: $(npm --version)"
}

#-------------------------------------------------------------------------------
# Function: check_signing_identity
# Description: Checks if a Developer ID certificate is available
# Input: None
# Output: Warning if no certificate found
# Called by: main
#-------------------------------------------------------------------------------
function check_signing_identity() {
    log_info "Checking for signing identity..."

    if security find-identity -v -p codesigning | grep -q "Developer ID Application"; then
        log_success "Developer ID Application certificate found"
        return 0
    else
        log_warning "No Developer ID Application certificate found"
        log_warning "The app will be built but may not pass Gatekeeper"
        return 1
    fi
}

#-------------------------------------------------------------------------------
# Function: install_dependencies
# Description: Installs npm dependencies if needed
# Input: None
# Output: npm install output
# Called by: main
#-------------------------------------------------------------------------------
function install_dependencies() {
    log_info "Installing dependencies..."
    cd "${SCRIPT_DIR}"

    if [[ ! -d "node_modules" ]] || [[ ! -d "node_modules/@electron/notarize" ]]; then
        npm install
    else
        log_info "Dependencies already installed"
    fi
}

#-------------------------------------------------------------------------------
# Function: clean_build
# Description: Removes previous build artifacts
# Input: None
# Output: None
# Called by: main (when --clean is passed)
#-------------------------------------------------------------------------------
function clean_build() {
    log_info "Cleaning previous build artifacts..."

    if [[ -d "${DIST_DIR}" ]]; then
        rm -rf "${DIST_DIR}"
        log_info "Removed dist directory"
    fi
}

#-------------------------------------------------------------------------------
# Function: build_dmg
# Description: Builds macOS DMG installer
# Input: do_notarize (boolean)
# Output: DMG file in dist directory
# Called by: main
#-------------------------------------------------------------------------------
function build_dmg() {
    local do_notarize="${1:-false}"

    log_info "Building macOS DMG installer..."
    cd "${SCRIPT_DIR}"

    if [[ "${do_notarize}" == "true" ]]; then
        log_info "Notarization ENABLED"
        npm run build:mac:dmg
    else
        log_info "Notarization DISABLED"
        SKIP_NOTARIZE=true npm run build:mac:dmg
    fi

    log_success "DMG build complete!"
}

#-------------------------------------------------------------------------------
# Function: build_zip
# Description: Builds macOS ZIP archive
# Input: do_notarize (boolean)
# Output: ZIP file in dist directory
# Called by: main
#-------------------------------------------------------------------------------
function build_zip() {
    local do_notarize="${1:-false}"

    log_info "Building macOS ZIP archive..."
    cd "${SCRIPT_DIR}"

    if [[ "${do_notarize}" == "true" ]]; then
        log_info "Notarization ENABLED"
        npm run build:mac:zip
    else
        log_info "Notarization DISABLED"
        SKIP_NOTARIZE=true npm run build:mac:zip
    fi

    log_success "ZIP build complete!"
}

#-------------------------------------------------------------------------------
# Function: show_output
# Description: Lists the build output files
# Input: None
# Output: List of files in dist directory
# Called by: main
#-------------------------------------------------------------------------------
function show_output() {
    echo ""
    log_info "Build output:"
    echo ""

    if [[ -d "${DIST_DIR}" ]]; then
        ls -lah "${DIST_DIR}"/*.dmg 2>/dev/null || true
        ls -lah "${DIST_DIR}"/*.zip 2>/dev/null || true
        echo ""
        log_success "${APP_NAME} build completed successfully!"
        echo ""
        echo "To install:"
        echo "  1. Open the DMG file in dist/"
        echo "  2. Drag DeepGuard to Applications"
        echo ""
    else
        log_error "No output found in ${DIST_DIR}"
    fi
}

#-------------------------------------------------------------------------------
# Function: main
# Description: Main entry point
# Input: Command line arguments
# Output: Build artifacts
# Called by: Script execution
#-------------------------------------------------------------------------------
function main() {
    local do_clean=false
    local do_notarize=false
    local skip_notarize=false
    local build_type="dmg"

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            -c|--clean)
                do_clean=true
                shift
                ;;
            -d|--dmg)
                build_type="dmg"
                shift
                ;;
            -z|--zip)
                build_type="zip"
                shift
                ;;
            -a|--all)
                build_type="all"
                shift
                ;;
            -n|--notarize)
                do_notarize=true
                shift
                ;;
            -s|--skip-notarize)
                skip_notarize=true
                shift
                ;;
            --setup)
                setup_credentials
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done

    echo ""
    echo "=========================================="
    echo "  ${APP_NAME} - macOS Build"
    echo "=========================================="
    echo ""

    # Load credentials from .env.build if exists
    load_credentials

    check_dependencies
    install_dependencies

    # Check signing identity
    check_signing_identity || true

    # Handle notarization flags
    if [[ "${skip_notarize}" == "true" ]]; then
        do_notarize=false
    fi

    if [[ "${do_notarize}" == "true" ]]; then
        if [[ -z "${APPLE_ID:-}" ]] || [[ -z "${APPLE_APP_SPECIFIC_PASSWORD:-}" ]] || [[ -z "${APPLE_TEAM_ID:-}" ]]; then
            log_error "Notarization requires APPLE_ID, APPLE_APP_SPECIFIC_PASSWORD, and APPLE_TEAM_ID"
            log_info "Run './build-mac.sh --setup' to configure credentials"
            exit 1
        fi
    fi

    if [[ "${do_clean}" == true ]]; then
        clean_build
    fi

    case "${build_type}" in
        dmg)
            build_dmg "${do_notarize}"
            ;;
        zip)
            build_zip "${do_notarize}"
            ;;
        all)
            build_dmg "${do_notarize}"
            build_zip "${do_notarize}"
            ;;
    esac

    show_output
}

# Run main function
main "$@"
