# Protection states

An Enterprise agent is always in exactly one of three states. The state depends on two things:
whether the computer is **enrolled** (an administrator has provisioned it for management) and whether
a **valid organisation policy** is active.

| | Built-in Protection | Managed Protection | Policy Error |
|---|---|---|---|
| When | Never provisioned: no trusted keys, no `Enrolled` marker, no revision floor, no required policy ID (a bare MSI install) | Enrolled, and a signed, valid, unexpired policy is active | Enrolled, but no valid policy can be enforced: missing, expired, bad signature, untrusted key, rollback, unsupported schema, needs a newer agent, insecure location |
| Rules | Compiled-in defaults (Standard mode, the same as a fresh Personal install). Credential rules are mandatory | The organisation policy (built-ins, mandatory, include and exclude rules, mode) | **None: sanitizing is disabled (fail closed)** |
| Hotkey / window | Sanitize | Sanitize | Refuse. Nothing is copied, and the user's clipboard is left alone |
| User preferences | Hotkey, paste-over and notifications can be changed | As the policy allows | Not relevant |
| Status bar | *Built-in protection* (neutral) | *Organization policy active* (green) | *Sanitizing disabled* (red), with the reason and the IT contact |
| Tray | *Policy: none - built-in protection* | *Policy: name (rev N)* | *Policy: NOT VALID - sanitizing disabled* |
| Audit / event log | 120 (warning) and 127 | 110 / 111 | 120-126 and **128 (error)** |
| IT contact shown | From HKLM `...\Support`, if set | From the policy | From HKLM `...\Support`, copied from the last deployed policy |

## Why a managed computer fails closed

A computer that was once managed must never quietly fall back to weaker protection:

- **Policy deleted.** The policy folder is writable only by administrators. If the file is removed or
  renamed anyway, the agent stops sanitizing rather than dropping the organisation's mandatory and
  include rules.
- **Policy expired.** `valid_until` is an administrator's decision that the policy must be replaced.
  The agent keeps refusing until a newer policy arrives.
- **Signature failure or untrusted key.** The file on disk is not what the organisation signed. Using
  the built-in rules would hand control to whoever replaced it.
- **Rollback.** An older revision is refused by the per-user high-water mark and the machine floor.
  Falling back to the built-in rules would be a downgrade by another route.

While the agent refuses, users see why and whom to contact. They can still copy with plain Ctrl+C, so
fix the cause quickly. The audit event **128** and the `-Action Status` exit code (30) make the state
visible in monitoring.

A rejected *update* never causes Policy Error while the previous valid policy is still in force. In that
case the agent keeps enforcing the previous policy and shows *Policy valid · update rejected* (event 112).

## How enrollment is recorded

Enrollment is stored only under `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise`, which standard users
cannot write:

| Signal | Written by |
|---|---|
| `Enrolled` = 1 (DWORD) | `Deploy-ClipSanitizerEnterprise.ps1` on every successful SetTrust or SetPolicy, so also every Policy Studio `Install.cmd` / `Update-Policy.cmd` |
| Any value under `TrustedKeys` (even a malformed one) | SetTrust, GPO |
| `MinimumPolicyRevision` / `MinimumPolicyEpoch` > 0, `RequiredPolicyId`, `PolicyPath` | SetPolicy `-SetRevisionFloor`, SetTrust `-RequiredPolicyId`, GPO |
| A build with pinned keys (`CLIPSAN_PINNED_KEYS`) | the organisation's own build |

Any one of these makes the computer managed. Computers deployed with 0.3.0, which wrote no `Enrolled`
marker, are therefore still recognised as managed after the upgrade to 0.3.1, through their trusted keys
and revision floor.

Nothing in the user's profile can enroll or un-enroll a computer. To return a computer to Built-in
Protection on purpose, run `Deploy-ClipSanitizerEnterprise.ps1 -Action Uninstall -RemoveTrust` (or delete
the registry key above as an administrator) and reinstall the MSI.

## Choosing a state for a rollout

- **Pilot or "protect now, manage later":** install the MSI alone. Users immediately get Built-in
  Protection.
- **Managed:** deploy a Policy Studio package (`Install.cmd`). From then on the computer is in Managed
  Protection, or in Policy Error until IT fixes the problem; it never drops to the built-in rules.
