#!/usr/bin/env sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
export PATH="/usr/local/bin:${HOME}/go/bin:${HOME}/.local/bin:${PATH}"

if [ "${AUTO_INSTALL:-0}" = "1" ] && [ -x "${HERE}/install.sh" ]; then
    "${HERE}/install.sh" || true
fi

exec python3 "${HERE}/orchestrator.py" "$@"
