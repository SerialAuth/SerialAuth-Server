#!/bin/sh
set -eu

preset="${1:-debug}"

case "$preset" in
    debug | release)
        ;;
    *)
        echo "unsupported build type '$preset' (expected 'debug' or 'release')" >&2
        exit 1
        ;;
esac

cd "$(dirname "$0")/../.."
cmake --preset "$preset"
cmake --build --preset "$preset"