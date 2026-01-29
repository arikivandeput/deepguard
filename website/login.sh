#!/bin/bash

# =============================================================================
# petervandeput.com Website - Container Login Script
# =============================================================================
# High-level function: Opens an interactive shell session inside the running
#                      website container.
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
readonly CONTAINER_NAME="petervandeput-website"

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

Open an interactive shell inside the petervandeput.com website container.

OPTIONS:
    -h, --help      Show this help message and exit

DESCRIPTION:
    Connects to the running container "${CONTAINER_NAME}" and opens
    an interactive /bin/sh session (Alpine Linux uses sh, not bash).

EOF
}

# -----------------------------------------------------------------------------
# Function: log_error
# -----------------------------------------------------------------------------
# What it does: Prints an error message to stderr.
# Input: Message string
# Output: Formatted message to stderr
# Called by: main
# -----------------------------------------------------------------------------
function log_error() {
    local message="$1"
    printf "[ERROR] %s\n" "${message}" >&2
}

# -----------------------------------------------------------------------------
# Function: check_container_running
# -----------------------------------------------------------------------------
# What it does: Verifies the container is running.
# Input: None
# Output: Error message and exit if not running
# Called by: main
# -----------------------------------------------------------------------------
function check_container_running() {
    if ! docker inspect --format='{{.State.Running}}' \
        "${CONTAINER_NAME}" 2>/dev/null | grep -q "true"; then
        log_error "Container '${CONTAINER_NAME}' is not running."
        log_error "Start it first with: ./start.sh"
        exit 1
    fi
}

# -----------------------------------------------------------------------------
# Function: main
# -----------------------------------------------------------------------------
# What it does: Main entry point for the script.
# Input: Command line arguments
# Output: Opens interactive shell in the container
# Called by: Script execution
# -----------------------------------------------------------------------------
function main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                show_usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                show_usage
                exit 1
                ;;
        esac
    done

    check_container_running
    docker exec -it "${CONTAINER_NAME}" /bin/sh
}

# Execute main function
main "$@"
