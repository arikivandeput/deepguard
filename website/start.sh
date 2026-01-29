#!/bin/bash

# =============================================================================
# petervandeput.com Website - Startup Script
# =============================================================================
# High-level function: Starts the petervandeput.com website with Docker
#                      Compose. Handles certificate generation and container
#                      startup.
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
Usage: $(basename "$0") [OPTIONS] [COMMAND]

Start the petervandeput.com website with Docker.

COMMANDS:
    start       Start the website container (default)
    stop        Stop the website container
    restart     Restart the website container
    status      Show container status
    logs        Show container logs
    clean       Stop and remove container

OPTIONS:
    -h, --help      Show this help message and exit

EXAMPLES:
    $(basename "$0")              # Start the website
    $(basename "$0") stop         # Stop the website
    $(basename "$0") restart      # Restart the website
    $(basename "$0") logs         # View logs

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
# Function: check_docker
# -----------------------------------------------------------------------------
# What it does: Verifies that Docker is installed and running.
# Input: None
# Output: Error message if Docker is not available
# Called by: main
# -----------------------------------------------------------------------------
function check_docker() {
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed. Please install Docker first."
        exit 1
    fi

    if ! docker info &> /dev/null; then
        log_error "Docker daemon is not running. Please start Docker."
        exit 1
    fi

    log_info "Docker is available."
}

# -----------------------------------------------------------------------------
# Function: ensure_certificates
# -----------------------------------------------------------------------------
# What it does: Generates SSL certificates if they don't exist.
# Input: None
# Output: Runs certificate generation script if needed
# Called by: start_website
# -----------------------------------------------------------------------------
function ensure_certificates() {
    if [[ ! -f "${CERTS_DIR}/${CERT_NAME}.crt" ]] || \
       [[ ! -f "${CERTS_DIR}/${CERT_NAME}.key" ]]; then
        log_info "SSL certificates not found. Generating..."
        "${SCRIPT_DIR}/generate-certs.sh"
    else
        log_info "SSL certificates exist."
    fi
}

# -----------------------------------------------------------------------------
# Function: start_website
# -----------------------------------------------------------------------------
# What it does: Starts the website container.
# Input: None
# Output: Starts container
# Called by: main
# -----------------------------------------------------------------------------
function start_website() {
    ensure_certificates

    log_info "Starting petervandeput.com website..."
    cd "${SCRIPT_DIR}"
    docker compose up -d

    log_success "Website started successfully!"
    echo ""
    echo "Access the website at:"
    echo "  https://localhost"
    echo "  https://petervandeput.com (if DNS configured)"
    echo ""
    echo "Note: You may need to accept the self-signed" \
        "certificate in your browser."
}

# -----------------------------------------------------------------------------
# Function: stop_website
# -----------------------------------------------------------------------------
# What it does: Stops the website container.
# Input: None
# Output: Stops container
# Called by: main
# -----------------------------------------------------------------------------
function stop_website() {
    log_info "Stopping website..."
    cd "${SCRIPT_DIR}"
    docker compose down 2>/dev/null || true
    log_success "Website stopped."
}

# -----------------------------------------------------------------------------
# Function: show_status
# -----------------------------------------------------------------------------
# What it does: Shows the status of the website container.
# Input: None
# Output: Container status
# Called by: main
# -----------------------------------------------------------------------------
function show_status() {
    log_info "Container status:"
    echo ""
    cd "${SCRIPT_DIR}"
    docker compose ps
}

# -----------------------------------------------------------------------------
# Function: show_logs
# -----------------------------------------------------------------------------
# What it does: Shows logs from the website container.
# Input: None
# Output: Container logs
# Called by: main
# -----------------------------------------------------------------------------
function show_logs() {
    cd "${SCRIPT_DIR}"
    docker compose logs -f
}

# -----------------------------------------------------------------------------
# Function: clean_up
# -----------------------------------------------------------------------------
# What it does: Stops container and removes resources.
# Input: None
# Output: Cleans up Docker resources
# Called by: main
# -----------------------------------------------------------------------------
function clean_up() {
    log_info "Cleaning up..."
    stop_website
    log_success "Cleanup complete."
}

# -----------------------------------------------------------------------------
# Function: main
# -----------------------------------------------------------------------------
# What it does: Main entry point for the script.
# Input: Command line arguments
# Output: Orchestrates container management
# Called by: Script execution
# -----------------------------------------------------------------------------
function main() {
    local command="start"

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                show_usage
                exit 0
                ;;
            start|stop|restart|status|logs|clean)
                command="$1"
                shift
                ;;
            *)
                log_error "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done

    check_docker

    case "${command}" in
        start)
            start_website
            ;;
        stop)
            stop_website
            ;;
        restart)
            stop_website
            start_website
            ;;
        status)
            show_status
            ;;
        logs)
            show_logs
            ;;
        clean)
            clean_up
            ;;
    esac
}

# Execute main function
main "$@"
