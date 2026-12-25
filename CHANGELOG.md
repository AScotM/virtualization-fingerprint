# Changelog

## 2.0.0

### Architecture

- Target Go 1.27; divide the original CLI into focused modules.
- Retain the original commands, add environment inspection, and keep the
  project dependency-free.
- Use explicit source and finding status, with limited-scope classification.

### Detection and diagnostics

- Bound correlated evidence by family; sort candidates deterministically.
- Report conflicts, generic hypervisor evidence, container markers and host
  capability indicators separately.
- Correct CPU record counting; expand CPU, NUMA, Virtio, storage, network,
  confidential-computing interface and kernel mitigation evidence.
- Distinguish Intel and AMD nested virtualization keys.
- Disable transport endpoint reads; inspect their metadata only.
- Bound systemctl probes; no offline service queries or live-host metadata
  substituted into offline reports.
- Constrain offline paths and refuse non-regular evidence reads.

### Reporting and drift

- Introduce report schema 2 with scope and collection status.
- Add a stable canonical SHA-256 evidence fingerprint and structured drift.
- Exclude volatile measurements by default; support opt-in comparison.
- Reject duplicate finding keys, incompatible scopes, and corrupted
  stable fingerprints. Retain guarded same-schema legacy comparison.
- Add private atomic CSV/JSON/text output, optional hostname/MAC redaction,
  terminal control sanitization, and automation-friendly exit codes.

### Validation

- 28 automated regression tests with synthetic filesystem fixtures (76.2% statement coverage).
- Go 1.27.5 build, vet, race-enabled tests, and Linux/amd64 native execution.
- Linux/arm64 cross-build (not executed).
- Native execution environment had limited visible hardware evidence;
  report correctly identified unavailable collections as partial.
- Actual Fedora/Rawhide KVM guest and live systemd integration validation
  remain target-host checks.
