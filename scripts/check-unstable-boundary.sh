#!/bin/sh
# Stable code must not reference crate::unstable (the reverse is fine).
# Only non-test code is checked: scanning stops at each file's first #[cfg(test)].
cd "$(dirname "$0")/.." || exit 1
bad=$(find src -name '*.rs' -not -path 'src/unstable/*' | while read -r f; do
    awk -v f="$f" '/#\[cfg\(test\)\]/{exit} /crate::unstable/ && $0 !~ /^[ \t]*\/\//{print f":"NR": "$0}' "$f"
done | grep -v '^src/basespec/room_versions.rs')
[ -z "$bad" ] || {
    echo "unstable leaked into stable code:"
    echo "$bad"
    exit 1
}
