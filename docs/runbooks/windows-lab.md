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
  inside dind (no host Docker socket).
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
  - explicit scope rule for `RunnerIP:5985` only.
- The QEMU runner is attached only to `rt-labwin-<engagementID>` at static
  `RunnerIP`. QEMU args include
  `-netdev user,id=n0,hostfwd=tcp:0.0.0.0:5985-:5985` inside the runner
  container and `-device virtio-net-pci,netdev=n0`; no host port is published.

## Tool execution contract

- `rubeus_action`, `mimikatz_action`, `sharphound_collect` are strict
  allowlisted manifests (`lab_profile=lab-windows`, `lab_only=false`,
  `requires_capabilities=["winrm","qemu_windows"]`).
- `internal/winrm` is internal-only (not an agent-facing tool): it validates
  the registered qemu-windows asset, scope, policy and lab environment, then
  runs the short-lived helper container from `pwnix-lab-wine:local` attached
  to `rt-labwin-<engagementID>`.
- Helper uploads the pinned tool binary (SHA-256 verified) and bounded `/work`
  inputs to `C:\ProgramData\rt\<sha256>\...`, runs a fixed allowlisted command
  line, downloads declared outputs (zip/JSON bounded) and always removes the
  remote temp directory + verifies removal. Failures still clean up and a
  missing cleanup verification fails closed.
- Step-up approvals (`credential_dump`, `kerberos_abuse`, `ad_graph`) use the
  shared U1 approval flow (request -> approve -> consume -> replay rejected).
  `actions` caps are enforced before tool side effects; `sessions`/`vms` caps
  are enforced before VM session creation.
- Extracted passwords/NTLM/Kerberos material is sealed into the vault with
  provenance and redacted from output/events/artifacts. Hash-only material is
  rejected where a password is required.
- After run/verification/replay, reset the VM to the clean snapshot
  (`WindowsRunner.ResetWindowsVM`, snapshot `clean`) and stop/remove the VM
  session; cleanup records an attestation.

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

Live QEMU/Windows checks are skipped unless `PWNIX_LAB_WINDOWS_LIVE=1` is set;
skipped checks report the exact reason with `t.Skip`, never pass. Default tests
use local fakes for the runtime/transport/vault/approvals.
