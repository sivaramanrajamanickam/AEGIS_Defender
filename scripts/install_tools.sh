#!/usr/bin/env bash
# Install the free scanners AEGIS can drive (Ubuntu / WSL2). NOT run in CI (the workflow installs its own).
# Start small on a ThinkPad: this installs the lightweight set only.
set -euo pipefail
sudo apt-get update && sudo apt-get install -y nmap golang-go git curl python3-pip
pip install --user semgrep
export PATH="$PATH:$(go env GOPATH)/bin"
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/zricethezav/gitleaks/v8@latest
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin
[ -d "$HOME/testssl.sh" ] || git clone --depth 1 https://github.com/testssl/testssl.sh "$HOME/testssl.sh"
sudo ln -sf "$HOME/testssl.sh/testssl.sh" /usr/local/bin/testssl.sh
nuclei -update-templates || true
echo 'Add to ~/.bashrc:  export PATH="$PATH:$(go env GOPATH)/bin:$HOME/.local/bin"'
echo "Then run: aegis tools   (shows which tools are installed AND actually executing)"
