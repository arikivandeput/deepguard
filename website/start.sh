#!/bin/bash

# =============================================================================
# DeepGuard Website - Startup Script
# =============================================================================
# High-level function: Starts the DeepGuard website with Docker Compose.
#                      Handles network creation, certificate generation, and
#                      container startup.
#
# Disclaimer: No warranties for correct function.
# Last-modified: 2025-01-28 [2025-01-28]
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
readonly NETWORK_NAME="web-proxy"
readonly CERTS_DIR="${SCRIPT_DIR}/nginx/certs"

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

Start the DeepGuard website with Docker.

COMMANDS:
    start       Start all containers (default)
    stop        Stop all containers
    restart     Restart all containers
    status      Show container status
    logs        Show container logs
    clean       Stop and remove containers, networks

OPTIONS:
    -h, --help      Show this help message and exit
    -p, --proxy     Start only the NGINX reverse proxy
    -w, --website   Start only the website container

EXAMPLES:
    $(basename "$0")              # Start everything
    $(basename "$0") --proxy      # Start only reverse proxy
    $(basename "$0") stop         # Stop everything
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
# Function: create_network
# -----------------------------------------------------------------------------
# What it does: Creates the shared Docker network if it doesn't exist.
# Input: None
# Output: Creates network or logs that it exists
# Called by: start_containers
# -----------------------------------------------------------------------------
function create_network() {
    if ! docker network inspect "${NETWORK_NAME}" &> /dev/null; then
        log_info "Creating Docker network: ${NETWORK_NAME}"
        docker network create "${NETWORK_NAME}"
    else
        log_info "Docker network exists: ${NETWORK_NAME}"
    fi
}

# -----------------------------------------------------------------------------
# Function: ensure_certificates
# -----------------------------------------------------------------------------
# What it does: Generates SSL certificates if they don't exist.
# Input: None
# Output: Runs certificate generation script if needed
# Called by: start_proxy
# -----------------------------------------------------------------------------
function ensure_certificates() {
    if [[ ! -f "${CERTS_DIR}/deepguard.crt" ]] || \
       [[ ! -f "${CERTS_DIR}/deepguard.key" ]]; then
        log_info "SSL certificates not found. Generating..."
        "${SCRIPT_DIR}/generate-certs.sh"
    else
        log_info "SSL certificates exist."
    fi
}

# -----------------------------------------------------------------------------
# Function: start_proxy
# -----------------------------------------------------------------------------
# What it does: Starts the NGINX reverse proxy container.
# Input: None
# Output: Starts container
# Called by: start_containers
# -----------------------------------------------------------------------------
function start_proxy() {
    log_info "Starting NGINX reverse proxy..."
    ensure_certificates
    cd "${SCRIPT_DIR}"
    docker compose -f docker-compose.nginx.yml up -d
}

# -----------------------------------------------------------------------------
# Function: start_website
# -----------------------------------------------------------------------------
# What it does: Starts the DeepGuard website container.
# Input: None
# Output: Starts container
# Called by: start_containers
# -----------------------------------------------------------------------------
function start_website() {
    log_info "Starting DeepGuard website..."
    cd "${SCRIPT_DIR}"
    docker compose up -d
}

# -----------------------------------------------------------------------------
# Function: start_containers
# -----------------------------------------------------------------------------
# What it does: Starts all containers (proxy and website).
# Input: proxy_only, website_only flags
# Output: Starts requested containers
# Called by: main
# -----------------------------------------------------------------------------
function start_containers() {
    local proxy_only="$1"
    local website_only="$2"

    create_network

    if [[ "${website_only}" == "true" ]]; then
        start_website
    elif [[ "${proxy_only}" == "true" ]]; then
        start_proxy
    else
        start_proxy
        start_website
    fi

    log_success "Containers started successfully!"
    echo ""
    echo "Access the website at:"
    echo "  https://localhost"
    echo "  https://deepguard.dev (if DNS configured)"
    echo ""
    echo "Note: You may need to accept the self-signed certificate in your browser."
}

# -----------------------------------------------------------------------------
# Function: stop_containers
# -----------------------------------------------------------------------------
# What it does: Stops all containers.
# Input: None
# Output: Stops containers
# Called by: main
# -----------------------------------------------------------------------------
function stop_containers() {
    log_info "Stopping containers..."
    cd "${SCRIPT_DIR}"
    docker compose down 2>/dev/null || true
    docker compose -f docker-compose.nginx.yml down 2>/dev/null || true
    log_success "Containers stopped."
}

# -----------------------------------------------------------------------------
# Function: show_status
# -----------------------------------------------------------------------------
# What it does: Shows the status of all containers.
# Input: None
# Output: Container status
# Called by: main
# -----------------------------------------------------------------------------
function show_status() {
    log_info "Container status:"
    echo ""
    docker ps --filter "network=${NETWORK_NAME}" \
        --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
}

# -----------------------------------------------------------------------------
# Function: show_logs
# -----------------------------------------------------------------------------
# What it does: Shows logs from all containers.
# Input: None
# Output: Container logs
# Called by: main
# -----------------------------------------------------------------------------
function show_logs() {
    cd "${SCRIPT_DIR}"
    docker compose -f docker-compose.nginx.yml logs -f &
    docker compose logs -f &
    wait
}

# -----------------------------------------------------------------------------
# Function: clean_up
# -----------------------------------------------------------------------------
# What it does: Stops containers and removes network.
# Input: None
# Output: Cleans up Docker resources
# Called by: main
# -----------------------------------------------------------------------------
function clean_up() {
    log_info "Cleaning up..."
    stop_containers
    if docker network inspect "${NETWORK_NAME}" &> /dev/null; then
        log_info "Removing network: ${NETWORK_NAME}"
        docker network rm "${NETWORK_NAME}" 2>/dev/null || true
    fi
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
    local proxy_only="false"
    local website_only="false"

    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                show_usage
                exit 0
                ;;
            -p|--proxy)
                proxy_only="true"
                shift
                ;;
            -w|--website)
                website_only="true"
                shift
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
            start_containers "${proxy_only}" "${website_only}"
            ;;
        stop)
            stop_containers
            ;;
        restart)
            stop_containers
            start_containers "${proxy_only}" "${website_only}"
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
