#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v buildozer >/dev/null 2>&1; then
  echo "Installing buildozer and cython..."
  python3 -m pip install --upgrade pip wheel setuptools cython==0.29.36 buildozer
fi

buildozer android debug
echo "APK generated inside ./bin/"
ls -lh bin/*.apk || true
