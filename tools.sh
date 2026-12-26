#!/usr/bin/env bash
# Installs the pinned scanners and rules into the folder given as $1.
set -euo pipefail
dir=${1:?usage: tools.sh <folder>}
mkdir -p "$dir/bin" && cd "$dir"

fetch() { # url sha256 output
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum --check --quiet -
}
gh=https://github.com
fetch $gh/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks.tgz
tar xzf gitleaks.tgz -C bin gitleaks && rm gitleaks.tgz
fetch $gh/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64 \
  8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494 bin/osv-scanner
fetch $gh/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 \
  c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 bin/opengrep
chmod +x bin/*

# A commit id is its own checksum.
rm -rf rules && git init -q rules
git -C rules fetch -q --depth 1 $gh/semgrep/semgrep-rules bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
git -C rules checkout -q FETCH_HEAD
