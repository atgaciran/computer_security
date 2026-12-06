#!/usr/bin/env bash
# =============================================================================
# WSL2 Native Setup for vLLM v0.32.0 (CUDA 12.9) — RTX 4060 8 GB VRAM
# =============================================================================
# Installs inside Linux $HOME (ext4) — NEVER on /mnt/c — for near-native speed.
# Usage inside WSL2 Ubuntu:
#   bash scripts/setup-wsl-vllm.sh

set -euo pipefail

VENV_DIR="$HOME/vllm-env"

echo "=== 1. Checking NVIDIA GPU inside WSL2 ==="
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader

echo "=== 2. Installing uv (if missing) ==="
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi

echo "=== 3. Creating Python 3.12 virtual environment at $VENV_DIR ==="
uv venv "$VENV_DIR" --python 3.12 --seed --managed-python
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

echo "=== 4. Installing vLLM 0.32.0 (CUDA 12.9 wheels) ==="
uv pip install "vllm==0.32.0" \
  --extra-index-url "https://wheels.vllm.ai/0.32.0/cu129" \
  --torch-backend=cu129

echo "=== 5. Downloading precompiled FlashInfer kernels ==="
vllm download-kernels || true

echo "✅ Done! Start vLLM with: bash scripts/start-vllm-wsl.sh"
