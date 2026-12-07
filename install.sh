#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$PATH:$GOPATH/bin:/usr/local/go/bin:$HOME/.local/bin"
mkdir -p "$GOPATH/bin" "$HOME/.local/bin"
PIP_FLAGS="${PIP_FLAGS:-}"

echo "[*] Python dependencies and pip-based tools"
python3 -m pip install $PIP_FLAGS -r "$HERE/requirements.txt"

if command -v go >/dev/null 2>&1; then
    echo "[*] Go-based tools"
    for pkg in \
        github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
        github.com/tomnomnom/assetfinder@latest \
        github.com/projectdiscovery/katana/cmd/katana@latest \
        github.com/d3mondev/puredns/v2@latest; do
        go install "$pkg" || echo "[!] go install failed: $pkg"
    done
else
    echo "[!] 'go' not found - install Go to enable subfinder/assetfinder/katana/puredns"
fi

if ! command -v massdns >/dev/null 2>&1; then
    echo "[*] building massdns"
    tmp="$(mktemp -d)"
    if git clone --depth 1 https://github.com/blechschmidt/massdns.git "$tmp" && make -C "$tmp"; then
        install -m 0755 "$tmp/bin/massdns" "$GOPATH/bin/massdns" && echo "[*] massdns installed"
    else
        echo "[!] massdns build skipped"
    fi
    rm -rf "$tmp"
fi

echo "[*] setup complete - put your keys in .env (copy .env.example), then run the agent"
