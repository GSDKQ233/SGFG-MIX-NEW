#!/usr/bin/env python3
"""Check the Windows GUI transport dependency graph. No SBOM/legal certification."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXACT = {
    "github.com/zjl88858/oh-my-hysteria/core/v2": "core",
    "github.com/zjl88858/oh-my-hysteria/extras/v2": "extras",
    "github.com/apernet/quic-go": "third_party/quic-go",
}
EXCLUDED = ("github.com/zjl88858/oh-my-hysteria/app", "github.com/apernet/hysteria/",
            "github.com/sagernet/sing-tun", "github.com/sagernet/sing-box",
            "github.com/metacubex/mihomo", "golang.zx2c4.com/wintun")


def main():
    fmt = "{{.ImportPath}}{{if .Module}}|{{.Module.Path}}|{{if .Module.Replace}}{{.Module.Replace.Dir}}{{end}}{{end}}"
    raw = subprocess.check_output(
        ["go", "list", "-buildvcs=false", "-mod=readonly", "-tags=production", "-deps", "-f", fmt, "."],
        cwd=ROOT, env={**os.environ, "GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOWORK": "off"}, text=True)
    seen = set()
    count = 0
    for line in raw.splitlines():
        fields = line.split("|")
        if any(fields[0] == prefix.rstrip("/") or fields[0].startswith(prefix.rstrip("/") + "/") for prefix in EXCLUDED):
            raise ValueError("unexpected linked component in the GUI: " + fields[0])
        if len(fields) != 3:
            continue
        count += 1
        _, mod, local = fields
        if mod in EXACT:
            expected = ROOT / "third_party" / "oh-my-hysteria" / EXACT[mod]
            if not local or Path(local).resolve() != expected.resolve():
                raise ValueError("unverified source replacement for " + mod)
            seen.add(mod)
    if seen != EXACT.keys():
        raise ValueError("missing required transport module(s): " + ", ".join(EXACT.keys() - seen))
    print(f"Verified 3 exact source replacements in Windows amd64 GUI graph ({count} module-package records).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as err:
        print(err, file=sys.stderr)
        raise SystemExit(1)
