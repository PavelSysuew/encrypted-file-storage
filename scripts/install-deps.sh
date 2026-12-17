#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update
sudo apt-get install build-essential cmake libboost-dev libssl-dev libsqlite3-dev \
    libsodium-dev nlohmann-json3-dev openssl curl python3
