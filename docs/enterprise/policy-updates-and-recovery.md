# Policy updates, rollback protection and recovery

## Updating a policy (no reinstall)

1. Edit the source policy and **increase `revision`**.
2. `clipsan-policy validate` then `clipsan-policy sign ... --out policy.signed.json`.
3. Deploy with `Deploy-ClipSanitizerEnterprise.ps1 -Action SetPolicy -PolicyFile policy.signed.json [-SetRevisionFloor]`.

The script copies the file into the protected policy folder as `.policy.json.staged` and verifies the
**staged bytes** with `clipsan-policy verify --machine`, which applies the same checks as the agent. It
then swaps it in with an atomic file replace and keeps the previous file as `policy.previous.json`. A
rejected file never replaces the active one.

## How running agents pick it up

- Each agent watches the policy folder with a Windows change notification. The thread sleeps in the
  kernel and does no polling. About 0.75 s after a change it reads the file once, verifies it, builds the
  new rule set **in the background**, and then swaps it in atomically. A sanitization in progress
  finishes with the old rules, and the next one uses the new rules. Mixed policies are not possible.
- Users see a notification *Organization policy updated* and the new revision in the status bar.
- If the new file is rejected (bad signature, invalid, rollback ...), the **previous valid policy stays
  active**. The status shows *Policy valid · update rejected* with the reason, and an audit event is
  written.
- A user (or helpdesk) can force a check with **Reload policy** in the window or tray menu. Running
  `ClipSanitizerEnterprise.exe --reload-policy` in the user session does the same.
- Copy tools that do not write atomically (e.g. GPP Files) may trigger one rejected read of a
  half-written file. The next change notification, when the write completes, loads the full file.
  Prefer the deployment script, which replaces files atomically.

## Rollback protection

A policy carries `(revision_epoch, revision)`. An agent refuses a policy whose pair is lower than:

- the **highest pair this user's agent has already accepted** (stored in
  `%LOCALAPPDATA%\app.clipsanitizer.enterprise\policy-state.json`, together with the payload hash; the
  same revision with different content is also refused), or
- the **machine floor** `HKLM\SOFTWARE\Policies\ClipSanitizer\Enterprise\MinimumPolicyEpoch` /
  `MinimumPolicyRevision` (admin-only; written by `-SetRevisionFloor`).

The mark is **not** scoped by `policy_id`. Revisions are one organisation-wide sequence per signing
authority, so an old policy from another lineage cannot be replayed either. When you introduce a new
`policy_id`, continue the revision numbering, or start it at 1 with a higher `revision_epoch`.

This stops an old, validly signed policy (for example a more permissive one) from being replayed by
copying it back into place. A lower number alone is never treated as authorisation.

**Limits:** a local administrator controls both the machine floor and the files, so this protects
against accidents and against non-admin users, not against a local administrator. A user can delete
their own `policy-state.json`, but cannot write the policy folder, so the machine floor still applies.

## Authorised rollback (recovery)

Revisions only move forward. To go back to older **rules**:

- **Normal case:** re-issue the older rules with a **new, higher revision** and sign them. No special
  handling is needed.
- **Revision numbers went wrong** (for example a policy was signed with revision 9999999 by mistake, or
  a compromised key signed very high revisions): sign the intended policy with a **higher
  `revision_epoch`** (for example `1`) and any revision number. Epoch `n+1` is accepted over everything
  in epoch `n`. Then raise the machine floor to the new epoch (`-SetRevisionFloor`), so that policies
  from the old epoch can no longer be replayed. Because the epoch is inside the signed payload, only a
  holder of the signing key can authorise this.
- **Machine floor set too high by mistake:** an administrator removes or lowers the HKLM values:
  `Remove-ItemProperty HKLM:\SOFTWARE\Policies\ClipSanitizer\Enterprise -Name MinimumPolicyRevision,MinimumPolicyEpoch`.

## Recovering a machine without a valid policy

Symptoms on a managed computer (Policy Error): the status bar shows **Sanitizing disabled** with the
reason and the IT contact, the tray reads *Policy: NOT VALID - sanitizing disabled*, and audit events
120-126 and 128 appear. Nothing is sanitized and nothing is copied, by design: a managed computer never
falls back to the weaker built-in rules ([protection-states.md](protection-states.md)). Deploy a valid
policy (a new Policy Studio package, or `-Action SetPolicy`) and agents recover within seconds.

1. `& "C:\Program Files\ClipSanitizer Enterprise\clipsan-policy.exe" verify C:\ProgramData\ClipSanitizer\Enterprise\policy.json --machine`
   shows the exact reason.
2. Fix the cause: deploy a valid policy (`-Action SetPolicy`), provision the missing key (`-Action SetTrust`),
   or re-sign an expired policy.
3. Agents pick up the fix automatically, or the user clicks **Reload policy**.
