#!/bin/bash
# expcode client:  ./client.sh --setup NAME --ssh you@host   (once)   then   ./client.sh NAME
# Needs only Python 3.9+ (standard library). ./client.sh --help for everything.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${EXPCODE_PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3 /usr/bin/python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
      PY="$c"; break
    fi
  done
fi
[ -n "$PY" ] || { echo "client.sh: need Python 3.9+ (set EXPCODE_PYTHON)" >&2; exit 2; }
exec "$PY" "$HERE/expcode_client.py" "$@"
