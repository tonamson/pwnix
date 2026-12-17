#!/usr/bin/env bash
# Alias wrapper for scripts/llm-validation.sh (OWASP lab + local LLM validation).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/llm-validation.sh" "$@"
