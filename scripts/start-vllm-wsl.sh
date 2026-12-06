#!/usr/bin/env bash
# =============================================================================
# Start vLLM OpenAI-Compatible Server in WSL2 (Tuned for RTX 4060 8 GB VRAM)
# =============================================================================

set -euo pipefail

VENV_DIR="${VENV_DIR:-$HOME/vllm-env}"
MODEL="${VLLM_MODEL:-cyankiwi/Qwen3.5-4B-AWQ-4bit}"
export HF_HOME="${HF_HOME:-/mnt/e/AI_Models}"

if [ -f "$VENV_DIR/bin/activate" ]; then
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
fi

echo "🚀 Starting vLLM ($MODEL) on http://127.0.0.1:8000/v1 (HF_HOME=$HF_HOME) ..."
exec vllm serve "$MODEL" \
  --host 0.0.0.0 \
  --port 8000 \
  --language-model-only \
  --enable-auto-tool-choice \
  --tool-call-parser qwen3_coder \
  --reasoning-parser qwen3 \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  --gpu-memory-utilization 0.80 \
  --max-model-len 8192 \
  --max-num-seqs 16 \
  --max-num-batched-tokens 2048 \
  --max-cudagraph-capture-size 64
