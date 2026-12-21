# Windows-native lab runbook (QEMU Windows VM + WinRM)

This runbook covers the U3 Windows-native tools (Rubeus, Mimikatz, SharpHound)
executed only inside the isolated QEMU Windows lab VM. There is no host Wine or
host WinRM fallback.

## Prerequisites (operator-supplied)

- Base image `windows.qcow2` + `windows.qcow2.sha256` inside the Docker volume
  `pwnix-lab-vm-images` (never bundled or redistributed). Validate with:

  ```sh
  ./scripts/pwnix-lab-windows.sh validate
  ```

- `pwnix-qemu-runner:local` inside dind (from `docker/qemu-runner.Dockerfile`)
  and the canonical transfer/helper image `pwnix-lab-wine:local` built lazily
  inside dind from `docker/lab-wine-runner.Dockerfile` (pinned Python base,
  pywinrm 0.5.0 hash-locked, pinned Rubeus/Mimikatz/SharpHound binaries
  fetched/verified by `docker/windows-tools/fetch-tools.py`; operator-staged
  binaries require a matching checksum in `docker/windows-tools/staged/`).
  No host Docker socket.
- Engagement `environment=lab`, policy `phase3_enabled=true`, lab profile
  `lab-windows` enabled, and global lab settings allowing `lab-windows`.
- A `credential_ref` vault credential (password kind; hash-only material fails
  closed) for WinRM guest authentication. Secrets are resolved transiently into
  `/work/.winrm/secret` (0400) inside the short-lived helper container and are
  never passed in argv/env/events/logs.

## Isolated network and topology

- `sandbox.Manager.EnsureLabWindowsNetwork(ctx, engagementID)` creates/reuses
  internal dind network `rt-labwin-<engagementID>` with a deterministic
  non-overlapping subnet, no masquerade, no host publication and labels
  `rt.engagement=<engagementID>`, `rt.profile=lab-windows`.
- `services.EnsureWindowsVMTopology` registers:
  - segment `lab-windows-<engagementID>` (CIDR = allocated subnet);
  - VM asset stored as kind `host` (applied topology migration CHECK) with
    attributes `kind:"vm"`, provider `qemu`, profile `qemu-windows`, address
    `RunnerIP`, port `5985`, `winrm_port:5985` and `vm_session_id`;
  - requires an existing operator-defined exact scope rule for
    `RunnerIP:5985`; topology registration fails closed instead of silently
    widening scope.
- The QEMU runner is attached only to `rt-labwin-<engagementID>` at static
  `RunnerIP`. QEMU args include
  `-netdev user,id=n0,hostfwd=tcp:0.0.0.0:5985-:5985` inside the runner
  container and `-device virtio-net-pci,netdev=n0`; no host port is published.

## Tool execution contract

- `rubeus_action`, `mimikatz_action`, `sharphound_collect` are strict
  allowlisted manifests (`lab_profile=lab-windows`, `lab_only=true`,
  `allowed_roles=["recon","analyst","exploit","verifier"]`,
  `requires_capabilities=["winrm","qemu_windows"]`) routed through
  `toolexec.WindowsNativeRunner` -> `services.WindowsRunner.RunApproved`.
  `credential_ref` remains target credential material (only for credentialed
  Rubeus actions / SharpHound). Optional `winrm_credential_ref` is the
  distinct WinRM guest transport credential (strict ID-only reference bound in
  approval hashes/args, resolved transiently by `winrm.Client` into the 0400
  helper secret file; never included in tool argv/command/logs/events). For
  non-credential Rubeus actions (`kerberoast`, `asreproast`, `tgtdeleg`,
  `dump`) supply `winrm_credential_ref` only; no `/creduser`, password,
  placeholder, or target credential args are sent to Rubeus. Mimikatz's
  optional `credential_ref` still falls back as the WinRM transport credential
  when `winrm_credential_ref` is omitted. The legacy
  `atomic_run.windows_wine` Wine variant fails closed explicitly because
  `pwnix-lab-wine:local` is the WinRM helper/transfer image without Wine.
- `internal/winrm` is internal-only (not an agent-facing tool): it validates
  the registered qemu-windows asset, scope, global lab settings, policy and
  lab environment, then runs the short-lived helper container from
  `pwnix-lab-wine:local` attached to `rt-labwin-<engagementID>`.
- `rt-winrm-helper` is a real pywinrm WSMan Send/Receive helper (no stub exit
  70): it uploads the pinned tool binary from `/opt/rt-windows-tools/<sha>/
  <binary>` (image build verifies SHA-256) and bounded `/work` inputs to
  `C:\ProgramData\rt\<sha256>\...`, runs a fixed allowlisted command line,
  downloads declared outputs (zip/JSON bounded) and always removes the remote
  temp directory + verifies removal. Failures still clean up, cleanup failure
  fails closed, and helper container Stop/Cleanup errors are propagated.
- Step-up approvals (`credential_dump`, `kerberos_abuse`, `ad_graph`) use the
  shared U1 approval flow (request -> approve -> consume -> replay rejected).
  `actions` caps are enforced before tool side effects; `sessions`/`vms` caps
  are enforced before VM session creation.
- Extracted passwords/NTLM/Kerberos material is sealed into the vault with
  provenance and redacted from output/events/artifacts. Hash-only material is
  rejected where a password is required.
- After run/verification/replay, reset the VM to the clean snapshot through
  `WindowsRunner.ResetWindowsVMForEngagement(ctx, engagementID, sessionID,
  snapshot)` (snapshot binds into the approval hash and the session must
  belong to the same engagement) and stop/remove the VM session; cleanup
  removes the isolated lab-windows network/topology and records an attestation.

## Failure modes (fail closed)

- KVM unavailable: QEMU may run TCG; boot is slow. Never fall back to host
  execution.
- Missing `windows.qcow2`, `pwnix-qemu-runner:local`, `pwnix-lab-wine:local`,
  runner/VM, WinRM listener, network, or pinned tool checksum: run fails with a
  clear error; no fake success.
- Targets outside the registered qemu-windows asset, wrong network/segment,
  wrong port, non-lab environment, missing lab-windows policy or scope denial
  are rejected before any approval/transport side effect.

## Live gated check

Python wrapper/helper checks (run in the locked Docker `gotool` image):

```
python3 docker/lab-tools/test_wrappers.py
python3 docker/windows-tools/test_rt_winrm_helper.py
```

The WinRM helper uploads binaries in bounded 16 KiB chunks and asserts every
PowerShell `run_ps` request stays below the PyWinRM/WSMan `MaxEnvelopeSize`
(153600 bytes including a conservative SOAP envelope allowance).

Live QEMU/Windows checks are skipped unless `PWNIX_LAB_WINDOWS_LIVE=1` is set
and the operator-supplied `windows.qcow2` / runner / helper assets exist;
skipped checks report the exact reason with `t.Skip`, never pass. Default tests
use local fakes for the runtime/transport/vault/approvals and Python wrapper
tests exercise the real wrapper/helper behavior at the boundary.
