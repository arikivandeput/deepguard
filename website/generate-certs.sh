#!/bin/bash

# =============================================================================
# Generate Self-Signed SSL Certificates for petervandeput.com
# =============================================================================
# High-level function: Generates self-signed SSL certificates for local
#                      development and testing of the website.
#
# Disclaimer: No warranties for correct function.
# Last-modified: 2025-01-29 [2025-01-29]
# Operating systems: Linux, macOS
# Written by: Peter van de Put
#
# Variable names are uppercased if the variable is read-only or if it is an
# external variable.
# =============================================================================

set -o errexit  # abort on nonzero exitstatus
set -o nounset  # abort on unbound variable
set -o pipefail # don't hide errors within pipes

# -----------------------------------------------------------------------------
# Global Variables (read-only)
# -----------------------------------------------------------------------------
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly CERTS_DIR="${SCRIPT_DIR}/nginx/certs"
readonly CERT_NAME="petervandeput"
readonly VALIDITY_DAYS_IN_DAYS=365
readonly KEY_SIZE_IN_BITS=2048
readonly COUNTRY="US"
readonly STATE="Florida"
readonly CITY="St. Petersburg"
readonly ORGANIZATION="Peter van de Put"
readonly ORGANIZATIONAL_UNIT="Development"
readonly COMMON_NAME="petervandeput.com"
readonly EMAIL="admin@petervandeput.com"

# -----------------------------------------------------------------------------
# Function: show_usage
# -----------------------------------------------------------------------------
# What it does: Displays usage information for this script.
# Input: None
# Output: Usage text to stdout
# Called by: main (when -h or --help is passed)
# -----------------------------------------------------------------------------
function show_usage() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS]

Generate self-signed SSL certificates for petervandeput.com website.

OPTIONS:
    -h, --help      Show this help message and exit
    -f, --force     Overwrite existing certificates
    -d, --days N    Certificate validity in days (default: ${VALIDITY_DAYS_IN_DAYS})

EXAMPLES:
    $(basename "$0")              # Generate certificates
    $(basename "$0") --force      # Regenerate certificates
    $(basename "$0") -d 730       # Valid for 2 years

DESCRIPTION:
    This script generates self-signed SSL certificates for local development
    and testing. The certificates will be created in:
    ${CERTS_DIR}

    Generated files:
    - ${CERT_NAME}.key  (Private key)
    - ${CERT_NAME}.crt  (Certificate)
    - ${CERT_NAME}.pem  (Combined PEM file)

    For production, use Let's Encrypt or another trusted CA.

EOF
}

# -----------------------------------------------------------------------------
# Function: log_info
# -----------------------------------------------------------------------------
# What it does: Prints an informational message to stdout.
# Input: Message string
# Output: Formatted message to stdout
# Called by: Various functions
# -----------------------------------------------------------------------------
function log_info() {
    local message="$1"
    printf "[INFO] %s\n" "${message}"
}

# -----------------------------------------------------------------------------
# Function: log_error
# -----------------------------------------------------------------------------
# What it does: Prints an error message to stderr.
# Input: Message string
# Output: Formatted message to stderr
# Called by: Various functions
# -----------------------------------------------------------------------------
function log_error() {
    local message="$1"
    printf "[ERROR] %s\n" "${message}" >&2
}

# -----------------------------------------------------------------------------
# Function: log_success
# -----------------------------------------------------------------------------
# What it does: Prints a success message to stdout.
# Input: Message string
# Output: Formatted message to stdout
# Called by: Various functions
# -----------------------------------------------------------------------------
function log_success() {
    local message="$1"
    printf "[SUCCESS] %s\n" "${message}"
}

# -----------------------------------------------------------------------------
# Function: check_openssl
# -----------------------------------------------------------------------------
# What it does: Verifies that OpenSSL is installed and available.
# Input: None
# Output: Error message if OpenSSL is not found
# Called by: main
# -----------------------------------------------------------------------------
function check_openssl() {
    if ! command -v openssl &> /dev/null; then
        log_error "OpenSSL is not installed. Please install it first."
        exit 1
    fi
    log_info "OpenSSL version: $(openssl version)"
}

# -----------------------------------------------------------------------------
# Function: create_certs_directory
# -----------------------------------------------------------------------------
# What it does: Creates the certificates directory if it doesn't exist.
# Input: None
# Output: Creates directory or logs that it exists
# Called by: main
# -----------------------------------------------------------------------------
function create_certs_directory() {
    if [[ ! -d "${CERTS_DIR}" ]]; then
        log_info "Creating certificates directory: ${CERTS_DIR}"
        mkdir -p "${CERTS_DIR}"
    else
        log_info "Certificates directory exists: ${CERTS_DIR}"
    fi
}

# -----------------------------------------------------------------------------
# Function: check_existing_certs
# -----------------------------------------------------------------------------
# What it does: Checks if certificates already exist.
# Input: force_overwrite flag
# Output: Returns 0 if should proceed, 1 if should skip
# Called by: main
# -----------------------------------------------------------------------------
function check_existing_certs() {
    local force_overwrite="$1"

    if [[ -f "${CERTS_DIR}/${CERT_NAME}.crt" ]] && \
       [[ -f "${CERTS_DIR}/${CERT_NAME}.key" ]]; then
        if [[ "${force_overwrite}" == "true" ]]; then
            log_info "Force flag set. Overwriting existing certificates."
            return 0
        else
            log_info "Certificates already exist. Use --force to overwrite."
            return 1
        fi
    fi
    return 0
}

# -----------------------------------------------------------------------------
# Function: generate_certificates
# -----------------------------------------------------------------------------
# What it does: Generates self-signed SSL certificates using OpenSSL.
# Input: validity_days
# Output: Certificate files in CERTS_DIR
# Called by: main
# -----------------------------------------------------------------------------
function generate_certificates() {
    local validity_days="$1"

    log_info "Generating self-signed certificates..."
    log_info "  Domain: ${COMMON_NAME}"
    log_info "  Validity: ${validity_days} days"
    log_info "  Key size: ${KEY_SIZE_IN_BITS} bits"

    # Generate private key and certificate in one command
    openssl req -x509 \
        -nodes \
        -days "${validity_days}" \
        -newkey "rsa:${KEY_SIZE_IN_BITS}" \
        -keyout "${CERTS_DIR}/${CERT_NAME}.key" \
        -out "${CERTS_DIR}/${CERT_NAME}.crt" \
        -subj "/C=${COUNTRY}/ST=${STATE}/L=${CITY}/O=${ORGANIZATION}/OU=${ORGANIZATIONAL_UNIT}/CN=${COMMON_NAME}/emailAddress=${EMAIL}" \
        -addext "subjectAltName=DNS:${COMMON_NAME},DNS:www.${COMMON_NAME},DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=CA:FALSE" \
        -addext "keyUsage=digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth"

    # Create combined PEM file
    cat "${CERTS_DIR}/${CERT_NAME}.crt" "${CERTS_DIR}/${CERT_NAME}.key" > \
        "${CERTS_DIR}/${CERT_NAME}.pem"

    # Set secure permissions
    chmod 600 "${CERTS_DIR}/${CERT_NAME}.key"
    chmod 600 "${CERTS_DIR}/${CERT_NAME}.pem"
    chmod 644 "${CERTS_DIR}/${CERT_NAME}.crt"
}

# -----------------------------------------------------------------------------
# Function: display_certificate_info
# -----------------------------------------------------------------------------
# What it does: Displays information about the generated certificate.
# Input: None
# Output: Certificate details to stdout
# Called by: main
# -----------------------------------------------------------------------------
function display_certificate_info() {
    log_info "Certificate details:"
    openssl x509 -in "${CERTS_DIR}/${CERT_NAME}.crt" -noout \
        -subject -issuer -dates | sed 's/^/  /'

    echo ""
    log_success "Certificates generated successfully!"
    echo ""
    echo "Files created:"
    echo "  - ${CERTS_DIR}/${CERT_NAME}.key (Private key)"
    echo "  - ${CERTS_DIR}/${CERT_NAME}.crt (Certificate)"
    echo "  - ${CERTS_DIR}/${CERT_NAME}.pem (Combined PEM)"
    echo ""
    echo "To trust this certificate on macOS, run:"
    echo "  sudo security add-trusted-cert -d -r trustRoot \\"
    echo "    -k /Library/Keychains/System.keychain \\"
    echo "    ${CERTS_DIR}/${CERT_NAME}.crt"
    echo ""
    echo "To trust this certificate on Linux, copy to:"
    echo "  /usr/local/share/ca-certificates/" \
        "and run: sudo update-ca-certificates"
    echo ""
}

# -----------------------------------------------------------------------------
# Function: main
# -----------------------------------------------------------------------------
# What it does: Main entry point for the script.
# Input: Command line arguments
# Output: Orchestrates certificate generation
# Called by: Script execution
# -----------------------------------------------------------------------------
function main() {
    local force_overwrite="false"
    local validity_days="${VALIDITY_DAYS_IN_DAYS}"

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                show_usage
                exit 0
                ;;
            -f|--force)
                force_overwrite="true"
                shift
                ;;
            -d|--days)
                if [[ -z "${2:-}" ]] || ! [[ "$2" =~ ^[0-9]+$ ]]; then
                    log_error "Option -d requires a numeric argument."
                    exit 1
                fi
                validity_days="$2"
                shift 2
                ;;
            *)
                log_error "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done

    echo "=============================================="
    echo "petervandeput.com SSL Certificate Generator"
    echo "=============================================="
    echo ""

    check_openssl
    create_certs_directory

    if check_existing_certs "${force_overwrite}"; then
        generate_certificates "${validity_days}"
        display_certificate_info
    fi
}

# Execute main function
main "$@"
