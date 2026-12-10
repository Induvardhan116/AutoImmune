#!/usr/bin/env bash
set -euo pipefail

# Run on an Ubuntu 22.04/24.04 cloud VM (e.g., Azure for Students B1s/B2s) with eBPF/BTF enabled
TETRA_VERSION="v1.3.0"
curl -LO "https://github.com/cilium/tetragon/releases/download/${TETRA_VERSION}/tetragon-${TETRA_VERSION}-amd64.tar.gz"
tar -xzf "tetragon-${TETRA_VERSION}-amd64.tar.gz"
sudo ./tetragon-${TETRA_VERSION}-amd64/install.sh
sudo mkdir -p /etc/tetragon/tetragon.tp.d
sudo cp deploy/tetragon/*.yaml /etc/tetragon/tetragon.tp.d/
sudo systemctl restart tetragon
sudo systemctl status tetragon --no-pager
