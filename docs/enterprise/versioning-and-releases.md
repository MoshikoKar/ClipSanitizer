# Versioning, build identification and releases

## One version source

`[workspace.package] version` in the root `Cargo.toml` is the single version for the app (both editions),
`clipsan-core` and `clipsan-policy`. It flows into:

- the executables' Windows version resources and the version shown in the window (`v0.x.y`), which is read
  at run time from the running binary and never hard-coded;
- the NSIS installer and the MSI `ProductVersion` (Tauri reads the Cargo version);
- `HKLM\SOFTWARE\ClipSanitizer\Enterprise\Version` (from the MSI `ProductVersion`);
- `clipsan-policy version`.

The Enterprise window also shows the edition, the active policy name / id / revision, the validation
state and the signing key id (see [troubleshooting.md](troubleshooting.md)).

## Artifacts

`build.ps1` writes to `dist/`:

| File | Edition | Purpose |
|---|---|---|
| `ClipSanitizer-Setup.exe` | Personal | per-user NSIS installer. **This name is what installed Personal clients (<= 0.2.x) download**, so it must not change |
| `ClipSanitizer-Personal-Setup.exe` | Personal | same file, edition-explicit name |
| `ClipSanitizer-portable.zip` | Personal | portable exe + `portable.txt` (used by the in-app updater) |
| `ClipSanitizer-Enterprise-x64.msi` | Enterprise | per-machine MSI |
| `ClipSanitizer-Enterprise-AdminKit.zip` | Enterprise | `clipsan-policy.exe`, schema, example policies, deployment scripts, this documentation |
| `SHA256SUMS.txt` | both | checksums (also used by the Personal updater) |

The admin kit build fails if it would contain `*.private.json`, `*.signed.json`, `*.pem` or `*.pfx`
files. Organisation policies and keys never belong in a public release.

```powershell
.\build.ps1                       # everything
.\build.ps1 -Edition Personal     # Personal only
.\build.ps1 -Edition Enterprise   # Enterprise MSI + admin kit
```

## Release process

1. Update `CHANGELOG.md` (a `## [x.y.z]` section) and the workspace version in `Cargo.toml`.
2. CI (`.github/workflows/ci.yml`) runs on every push and pull request: tests and clippy for both
   editions, plus an Enterprise MSI build with a full install / upgrade / uninstall cycle on a Windows
   runner.
3. Tag `vX.Y.Z`. `.github/workflows/release.yml` builds everything and publishes the GitHub Release.
4. Personal installs update themselves from that release. **Enterprise installs never do.** IT downloads
   the MSI, checks `SHA256SUMS.txt`, tests it, and deploys it with its own tools.

## Organisation-specific (pinned) builds

To compile your trust anchors into the binary (see [signing-and-keys.md](signing-and-keys.md#organisation-pinned-build)):

```powershell
$env:CLIPSAN_PINNED_KEYS = "<base64 public key>"
.\build.ps1 -Edition Enterprise
```

Keep such builds in your private software repository. They contain only public keys, but they
identify your organisation. Sign the MSI with your code-signing certificate (`signtool sign /fd SHA256 /tr
<timestamp url> /td SHA256 ClipSanitizer-Enterprise-x64.msi`).

## Compatibility promises

- Policy `schema_version` 1 is accepted by every 0.3+ agent. A future schema version will be refused by
  older agents (fail closed) rather than half-understood.
- `min_agent_version` lets a policy require a newer agent.
- Personal `settings.json` and Log Sanitizer `patterns.json` files keep working unchanged.
