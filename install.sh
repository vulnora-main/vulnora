#!/usr/bin/env bash
# Vulnora installer: downloads the project, creates your settings, starts it with Docker.
set -euo pipefail
REPO="vulnora-main/vulnora"
BRANCH="main"
DIR="${VULNORA_DIR:-$HOME/vulnora}"

say() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

for t in curl tar openssl; do command -v "$t" >/dev/null || die "'$t' is required but not installed."; done
command -v docker >/dev/null || die "Docker is required. Install it first: https://docs.docker.com/engine/install/"
if docker info >/dev/null 2>&1; then DOCKER="docker"; else DOCKER="sudo docker"; fi
$DOCKER compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (the 'docker compose' command)."

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
say "Downloading Vulnora..."
curl -fsSL "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$TMP/vulnora.tar.gz" || die "Download failed. Check your internet connection."
mkdir -p "$DIR"
tar -xzf "$TMP/vulnora.tar.gz" -C "$DIR" --strip-components=1

if [ ! -f "$DIR/.env" ]; then
  say "Creating your settings with a new admin key..."
  printf 'VULNORA_API_KEY=%s\nVULNORA_PUBLIC_URL=https://localhost:5000\n' "$(openssl rand -hex 24)" > "$DIR/.env"
  chmod 600 "$DIR/.env"
fi
mkdir -p "$DIR/data"; chmod 777 "$DIR/data" 2>/dev/null || true

cd "$DIR"
say "Building and starting Vulnora (the first time takes a few minutes)..."
$DOCKER compose up --build -d

say "Waiting for it to start..."
for _ in $(seq 1 40); do curl -sk -o /dev/null https://localhost:5000/ && break; sleep 3; done

KEY="$(grep '^VULNORA_API_KEY=' .env | cut -d= -f2)"
printf '\n\033[32mVulnora is running.\033[0m\n  Open:       https://localhost:5000   (accept the one-time certificate warning)\n  Admin key:  %s\n  Folder:     %s\n\nKeep the admin key private. Scan only sites you own or have written permission to test.\n' "$KEY" "$DIR"
