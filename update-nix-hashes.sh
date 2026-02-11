#!/usr/bin/env bash

# update-nix-hashes.sh
set -euo pipefail

log_info() {
    echo "[INFO] $(date '+%Y-%m-%d %H:%M:%S') - $1"
}

log_error() {
    echo "[ERROR] $(date '+%Y-%m-%d %H:%M:%S') - $1" >&2
}

if [ $# -ne 1 ]; then
    log_error "Missing version argument"
    echo "Usage: $0 <new-version>"
    exit 1
fi

NEW_VERSION=$1
log_info "Starting vendor hash update for version $NEW_VERSION"

# Update the version in the flake
log_info "Updating version in flake.nix to $NEW_VERSION"
sd 'modcheckVersion = ".*"' "modcheckVersion = \"$NEW_VERSION\"" flake.nix

# Set vendorHash to empty to make Nix compute the new hash
log_info "Setting vendorHash to empty to compute new hash"
sd 'vendorHash = ".*"' 'vendorHash = ""' flake.nix

# Try to build the package to get the new hash
log_info "Building package to compute new vendor hash"
BUILD_OUTPUT=$(nix build 2>&1 || true)
NEW_HASH=$(echo "$BUILD_OUTPUT" | grep 'got:.*sha256' | sed 's/.*got:\s*\(sha256-[A-Za-z0-9+\/]*=\).*/\1/' | grep -o 'sha256-[A-Za-z0-9+/]*=' | head -1 | sed 's/\//\\\//g')

if [ -z "$NEW_HASH" ]; then
    log_error "Failed to extract new hash from nix build output"
    exit 1
fi

# Update the hash in the flake
log_info "Updating flake.nix with new vendor hash"
sd 'vendorHash = ""' "vendorHash = \"$NEW_HASH\"" flake.nix

# Clean up
rm -rf result

log_info "Successfully updated flake.nix"
log_info "  - Version: $NEW_VERSION"
log_info "  - Vendor Hash: $NEW_HASH"
