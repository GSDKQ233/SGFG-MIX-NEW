# Windows GUI transport build, v1.4.0

This branch embeds **only** the OMHY Go packages used by the SGFG Windows
application. It does not embed the upstream TUN CLI. The separate historical
`TUI/` module has a different manifest; this procedure neither builds it nor
changes its dependencies.

## Source inputs and verification

| Input | Locked to |
|---|---|
| SGFG desktop Go toolchain | Go 1.27.4; `GOWORK=off` |
| OMHY core + extras | [v1.4.0, commit a532ac9acb19b06ff6e7d729686841f7d314ac0b](https://github.com/zjl88858/oh-my-hysteria/tree/a532ac9acb19b06ff6e7d729686841f7d314ac0b) |
| Patched QUIC | `third_party/quic-go` **inside the same commit**, based on `v0.65.1-0.20261109005002-2895f039137a`, not the public stock module with that version |
| Prepared tree | 808 files; SHA-256 of the sorted file manifest: `ae89f2b2f0460f4a16dbae005967b74f21f6f54da577483f3336f97aaf2223cc` |
| Frontend | Bun 1.3.14 in CI; `frontend/bun.lock` with `--frozen-lockfile` |

On a fresh Windows checkout, from the repository root:

```powershell
python build/bootstrap_omhy.py
python build/bootstrap_omhy.py --verify-only
$env:GOWORK = "off"
$env:GOTOOLCHAIN = "local"
go mod download
go mod tidy -diff
go mod verify
Push-Location frontend
bun install --frozen-lockfile
bun run typecheck
bun test
bun run build
Pop-Location
python build/verify_transport_graph.py
```

On Linux use `python3`. To work offline, use
`python build/bootstrap_omhy.py --archive <path-to-v1.4.0-source.tar.gz>`
instead of the first command and prepopulate the Go/Bun caches. The archive
must have the exact commit prefix, for example a tarball from
[the immutable codeload URL](https://codeload.github.com/zjl88858/oh-my-hysteria/tar.gz/a532ac9acb19b06ff6e7d729686841f7d314ac0b).
The check is on file **contents and paths**, not the tar/gzip byte encoding.
Modified local snapshots are rejected, not overwritten. Move an older checkout
out of `third_party/oh-my-hysteria` first; retain any local work elsewhere.
The snapshot must not be edited in place or committed. `go mod verify` alone
does **not** verify local replace targets; the bootstrap and graph checks do.
Bind generation runs against the target OS/architecture, not the Linux host;
Separate compilation and vet steps reject Go errors. The source-check workflow checks bindings with
the pinned Wails CLI, has read-only repository permissions and publishes nothing. It cross-compiles the GUI and helper independently. A successful
cross-build does not constitute Windows GUI, DNS, WFP or TUN acceptance.

## Transport policy boundaries

- `requirePQC` requires a hybrid ML-KEM **key exchange**. `pqcGroup` pins a
  specific supported hybrid group and implies this requirement. A different
  node pin conflicts with the local pin and fails closed; an omitted group
  cannot erase a local pin. The upstream groups for this snapshot are
  `X25519MLKEM768` and `SecP384r1MLKEM1024`.
- `requireMLDSA` independently requires the **verified server leaf key** to
  be ML-DSA. Neither option disables the normal trust chain or hostname
  verification; one does not imply the other. With neither requirement, the
  upstream compatibility defaults apply. Regenerate no keys or trust roots
  during normal use.
- Policy fields are **requirements**, not negotiated telemetry; this revision
  of the upstream Go client does not expose the negotiated KEM or leaf
  algorithm in its public handshake result. A listener existing locally is
  not evidence of an authenticated handshake or of protected system traffic.
- The normal public node entries contain no deployment credentials and are
  not usable until configured. Tests supply disposable synthetic nodes and
  trust anchors; none requires exporting real node credentials. The routing
  UI's local policy should be kept separate from imported route rules.

## License and release boundary

The bootstrap keeps the upstream MIT-0 and inherited license files unchanged,
including the full MIT/Apache-2.0/BSD texts in the snapshot. It retains whole
source directories for reproducibility; download scope does not imply binary
linkage. The graph check verifies the three local replacements and rejects
accidental import of the upstream CLI/stock Hysteria, sing-tun, sing-box,
Mihomo or the Wintun Go package into the **GUI**. It is not a legal-status
scanner, safety certification or a license inventory for the helper.

This is **not a distributable binary bundle**. Before distributing either
binary, enumerate the actual production dependencies of that binary (for
example, `go version -m <exe>` plus the matching package graph), retained
notices including Go's runtime, transitive Go module notices and any assets
actually incorporated by the frontend bundler. Inspect the *installed* and
unpacked contents, not only a license staging directory. Audit any separate
engine/driver and its licensing, notices, source-delivery/signature obligations
and redistribution rights before including it. Do not bundle NetFilter SDK,
a routing engine or Wintun just because a local test installation has one.
