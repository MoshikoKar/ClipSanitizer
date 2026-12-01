# Policy signing, verification and key management

## How it works

- Policies are signed with **Ed25519** using the `ed25519-dalek` library, with strict verification that
  rejects malleable signatures and weak keys.
- The deployed file is a small JSON **envelope**:

  ```json
  {
    "clipsanitizer_signed_policy": 1,
    "algorithm": "Ed25519",
    "key_id": "3f9a0c1d2e3b4a59",
    "payload": "<base64 of the exact policy JSON bytes>",
    "signature": "<base64 signature>"
  }
  ```

- The signature covers `"ClipSanitizer-Policy-Signature-v1\n" + algorithm + "\n" + key_id + "\n" + payload bytes`.
  The algorithm and key id are therefore bound to the signature, and a key id cannot be swapped. The agent
  parses **exactly** the bytes that were verified, so no JSON canonicalisation is involved and there is
  no way to wrap a signature around different content. Unknown envelope fields are rejected.
- **Key id** = the first 16 hex characters of SHA-256(public key). **Fingerprint** = the full SHA-256 in
  hex. Compare the fingerprint out of band before you trust a key.
- Verification is entirely offline.

## The admin tool: `clipsan-policy.exe`

It ships in the admin kit and is also installed next to the agent, where it is used for verification on
endpoints. It never needs the agent to be running.

| Command | Purpose |
|---|---|
| `keygen --out-dir DIR [--comment TEXT]` | New key pair: `<keyid>.private.json` + `<keyid>.public.json` |
| `validate POLICY.json [--agent-version X.Y.Z] [--no-examples] [--json]` | Schema, rule safety, mandatory-rule and exclusion-conflict checks, rule examples |
| `sign POLICY.json --key PRIVATE.json --out SIGNED.json` | Validates first and refuses to sign an invalid policy. Self-verifies the output |
| `verify SIGNED.json --public-key PUB.json [...]` | Verify against given key(s) |
| `verify SIGNED.json --machine` | Verify exactly as the agent on this machine would (HKLM keys, revision floor, required policy id, validity, agent version) |
| `inspect SIGNED.json [--json]` | Show metadata **without** verifying (for diagnostics) |
| `test POLICY.json --input sample.txt [--output out.txt]` | Run the policy over sample text |
| `fingerprint PUBLIC.json` | Key id, fingerprint, base64 key |
| `machine-status` | Trusted keys, policy path, floor, required id (JSON) |

Exit codes: `0` ok, `1` policy invalid, `2` usage or file error, `3` signature or trust failure,
`4` not usable now (expired, not yet valid, agent too old, rollback).

### Typical signing session

```powershell
$Tool = ".\clipsan-policy.exe"
& $Tool validate .\contoso-policy.json
& $Tool test .\contoso-policy.json --input .\samples\helpdesk-ticket.txt
& $Tool sign .\contoso-policy.json --key E:\keys\3f9a0c1d2e3b4a59.private.json --out .\contoso-policy.signed.json
& $Tool verify .\contoso-policy.signed.json --public-key .\keys\3f9a0c1d2e3b4a59.public.json
```

Keep the **unsigned** source policy in version control: it is readable and diffable. Distribute only the
`.signed.json`.

## Protecting the private key

- Generate and keep it on an offline or tightly controlled admin workstation, or in a vault you control,
  and keep an offline backup.
- It is never needed on endpoints, in the MSI, in deployment shares or in source control. `build.ps1`
  refuses to package `*.private.json` files.
- Anyone holding the private key can author a policy that every endpoint trusting the key will accept.
  Treat it like a code-signing key.

## Choosing a trust model

| | Registry-provisioned keys (default) | Organisation-pinned build |
|---|---|---|
| Where trust lives | `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys` | Compiled into `ClipSanitizerEnterprise.exe` |
| Works with the public MSI | yes | no, you build your own MSI |
| Key rotation | registry update (GPO, Intune, RMM), no reinstall | new build + MSI upgrade |
| Who can change trust | local administrators | local administrators (by replacing the binary) |

Both are suitable. The registry model is recommended because rotation needs no reinstall. Neither model
can stop a local administrator, who controls the machine. See [security-model.md](security-model.md).

A key **next to the policy file** would not be a trust anchor, so ClipSanitizer never reads keys from the
policy folder.

### Registry-provisioned keys

The value name is the key id, and the data is the base64 public key (REG_SZ). An entry whose name does
not match its key is ignored and audited.

```powershell
# With the deployment script (verifies the fingerprint you obtained out of band)
.\deploy\Deploy-ClipSanitizerEnterprise.ps1 -Action SetTrust -PublicKeyFile .\3f9a0c1d2e3b4a59.public.json `
    -ExpectedFingerprint 5c1f...e9a2

# Equivalent raw registry write (e.g. GPO Preferences / Intune remediation)
# Create the key only if it is missing: `New-Item -Force` on an existing key deletes its values and
# subkeys (all trusted keys, the revision floor).
$k = "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys"
if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise\TrustedKeys" -Name "3f9a0c1d2e3b4a59" `
    -Value "<base64 public key>" -PropertyType String -Force | Out-Null
```

### Organisation-pinned build

```powershell
$env:CLIPSAN_PINNED_KEYS = "<base64 key 1>,<base64 key 2>"
.\build.ps1 -Edition Enterprise
```

The resulting binary trusts only those keys and ignores the registry list. Use your own code-signing
certificate on the resulting MSI.

## Key rotation (no reinstall)

1. **Generate** the new key: `clipsan-policy keygen --out-dir ...`. Record its fingerprint.
2. **Add** the new public key on all machines alongside the old one:
   `-Action SetTrust -PublicKeyFile new.public.json -ExpectedFingerprint <new>`. Wait until your
   deployment tool reports compliance.
3. **Re-sign** the current policy with the new key and a **higher revision**, then deploy it
   (`-Action SetPolicy`).
4. **Retire** the old key: `-Action SetTrust -PublicKeyFile new.public.json -ExpectedFingerprint <new> -RemoveOtherKeys`
   (or `-RemoveKeyId <old id>`). Policies signed with the old key, including stale copies, are now
   refused.
5. Destroy the old private key according to your key-management policy.

Running instances re-read the trusted keys on every policy load. A user can click **Reload policy** or
wait for the next policy change or sign-in.

### Lost or compromised key

- **Lost (not compromised):** follow the rotation steps above. Machines keep enforcing the current policy
  (already verified) until you deploy one signed with the new key.
- **Compromised:** immediately deploy the new key and **remove** the compromised one in the same change
  (`-RemoveOtherKeys`). Then deploy a policy signed with the new key with a higher revision, or a higher
  `revision_epoch` if the attacker may have signed very high revision numbers. Raise the machine floor
  (`-SetRevisionFloor`) after the clean policy is in place.
- **Expired key:** keys do not expire by themselves. Use `valid_until` in policies to force periodic
  re-signing if your process requires it.

## Where signing keys live

| Tool | Private key storage | Protects against | Does not protect against |
|---|---|---|---|
| Policy Studio | `signing-key.dpapi` in the administrator's profile: DPAPI (CurrentUser), folder ACL limited to that user and SYSTEM | Other Windows users, other computers, offline copies of the disk or backups | Any code running as the same Windows user (DPAPI decrypts for that user on request) |
| `clipsan-policy keygen` | A plain JSON file wherever you write it | Whatever protects that location (BitLocker, an offline USB stick, a vault) | Anyone who can read the file |

DPAPI protects stored key material. It is **not** a barrier against malware or scripts running in the
administrator's own session: they can decrypt the key or use the Studio directly. Keep the signing
account and workstation dedicated and clean, or sign offline with `clipsan-policy sign`. Private keys are
never embedded in the agent, the MSI, the AdminKit or a deployment package; only public keys are
distributed. `build.ps1` refuses to package an AdminKit that contains private key or signed policy files, and every Policy Studio package is checked for private key material by a unit test.
