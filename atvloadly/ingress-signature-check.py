#!/usr/bin/env python3
"""Fail the image build if the pinned upstream frontend no longer contains the
exact strings that the Ingress proxy's build-specific rewrites depend on.

The patterns are read from the template itself (the block between the
"Build-specific rewrites" markers), so adding a rule there automatically adds
it to this check. atvloadly embeds its web assets with go:embed, which stores
them uncompressed, so a byte search of the binary sees the same JavaScript the
browser receives.

Usage: ingress-signature-check.py <nginx template> <atvloadly binary>
"""
import re
import sys

START = '# ---- Build-specific rewrites'
END = '# ---- End of build-specific rewrites'
RULE = re.compile(r"^\s*sub_filter\s+'([^']+)'\s+'")
TAG = '[atvloadly-haos]'


def main(template_path: str, binary_path: str) -> int:
    with open(template_path, encoding='utf-8') as f:
        lines = f.read().splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip().startswith(START)]
    ends = [i for i, line in enumerate(lines) if line.strip().startswith(END)]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        print(f'{TAG} ERROR: build-specific rewrite markers missing or malformed in {template_path}', file=sys.stderr)
        return 1

    patterns = []
    for line in lines[starts[0] + 1:ends[0]]:
        match = RULE.match(line)
        if match:
            patterns.append(match.group(1))
    if not patterns:
        print(f'{TAG} ERROR: no sub_filter rules found in the build-specific block', file=sys.stderr)
        return 1

    with open(binary_path, 'rb') as f:
        data = f.read()

    missing = []
    for pattern in patterns:
        found = pattern.encode('utf-8') in data
        print(f"{TAG} ingress signature {'ok' if found else 'MISSING'}: {pattern}")
        if not found:
            missing.append(pattern)

    if missing:
        print(f'{TAG} ERROR: {len(missing)} Ingress rewrite signature(s) not found in {binary_path}. '
              'The upstream frontend changed: review the build-specific rewrites before updating.',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
