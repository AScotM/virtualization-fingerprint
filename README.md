# Virtualization Fingerprint 2.0.0

A read-only Linux virtualization inventory, diagnostics, and evidence drift
analysis tool written in Go. Designed for KVM/QEMU fleets, with inspectable
heuristics for other hypervisors and separate container evidence.

No third-party Go modules, daemon, privileged host interface, or external
database. Sysfs and procfs are inspected directly. Optional systemd service
queries are bounded and use no shell.

## Build

Requires Linux and Go 1.27 or newer. The project is intended for Fedora,
Fedora Rawhide, and RHEL-family systems as well as other Linux distributions.

```bash
go version
make check
make
./virtualization-fingerprint --version
```

Alternatively:

```bash
go build -trimpath -o virtualization-fingerprint .
go run . inspect -no-color
```

Version 2 has multiple Go source files; use `go run .` instead of
`go run main.go`.

## Usage

```bash
# Complete inspection
./virtualization-fingerprint
./virtualization-fingerprint inspect

# Individual collectors
./virtualization-fingerprint identity
./virtualization-fingerprint environment
./virtualization-fingerprint cpu
./virtualization-fingerprint virtio
./virtualization-fingerprint clock
./virtualization-fingerprint storage
./virtualization-fingerprint network
./virtualization-fingerprint memory
./virtualization-fingerprint security
./virtualization-fingerprint integration

# Reports in private files
./virtualization-fingerprint report -format json -output machine.json
./virtualization-fingerprint report -format csv -output machine.csv

# Skip systemctl probes and redact hostname and network MAC addresses
./virtualization-fingerprint report -no-services -redact -format json

# Collect two snapshots with the same scope
./virtualization-fingerprint report -no-services -format json -output before.json
./virtualization-fingerprint report -no-services -format json -output after.json

# Compare stable observations; optionally fail automation on drift
./virtualization-fingerprint compare -before before.json -after after.json
./virtualization-fingerprint compare -before before.json -after after.json -format json
./virtualization-fingerprint compare -before before.json -after after.json -include-volatile
./virtualization-fingerprint compare -before before.json -after after.json -fail-on-change

# Inspect a trusted offline snapshot of procfs/sysfs and configuration
./virtualization-fingerprint report -root /path/to/snapshot -format json
```

No root privileges are required for ordinary inspection. Restricted files
remain marked as unavailable; don't elevate permissions just to obtain a
clean report unless that suits your own operational requirements.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `-root` | `/` | Filesystem root; anything other than normalized / is offline |
| `-format` | text | text, json, csv |
| `-output` | - | stdout, or an atomically replaced private file |
| `-no-color` | false | Disable terminal colors; redirection and NO_COLOR also disable them |
| `-no-services` | false | Skip systemctl queries |
| `-redact` | false | Omit hostname and MAC addresses from reports |
| `-timeout` | 20s | Collection deadline; each systemctl call has a two-second deadline |
| `-strict` | false | Return exit 1 if requested collection is partial |
| `-before`, `-after` | none | JSON report inputs for compare |
| `-include-volatile` | false | Include runtime observations in comparisons |
| `-fail-on-change` | false | Return exit 1 when comparison detects changes |
| `-version` | | Display tool version |
| `-help` | | Display usage |

Boolean flags accept the Go flag syntax, for example `-no-services=true`.
For a single module, the classification is explicitly limited to that
module's evidence. Use `report` or `inspect` for the whole picture.

### Exit status

- **0:** Collection or comparison completed. Collection can be partial.
- **1:** Strict collection found incomplete evidence, or fail-on-change
  comparison found drift.
- **2:** Invalid arguments, invalid report, incompatible scopes, canceled
  collection, collector invariant/size limit failure, or file output failure.

JSON reports always expose collection states. CSV is a findings-only view;
use JSON for automated assessment of completeness and classification.

## Collectors

| Module | Evidence |
| --- | --- |
| identity | DMI firmware and platform strings, sysfs hypervisor and device-tree evidence |
| environment | Container markers, categorical cgroup hints, /dev/kvm visibility |
| cpu | Explicit processor IDs, per-record flag distribution, CPU masks, SMT and topology |
| virtio | Bus devices, drivers, status and modalias, kernel module visibility |
| clock | Active and available clocksource, clockevent, volatile uptime and RTC |
| storage | Model/vendor, sector counts and byte capacities, block queue attributes and drivers |
| network | Interface metadata, MAC, MTU, drivers, RX/TX queue counts, volatile link state |
| memory | Memory and huge pages, THP, NUMA node topology and distances |
| security | Lockdown, LSM, SELinux, KSM, nested virtualization, mitigations, IOMMU and confidential-computing interface presence |
| integration | Bounded unit status queries, Virtio port names and endpoint presence (metadata only) |

Neither the presence of a device node nor a service state proves its
functionality. No guest-agent transport is opened, read from or written to.
No kernel module is loaded, host configuration modified, or privileged
device operation performed.

## Evidence model

Classification groups vendor-specific signals into families (firmware,
hypervisor interface, active clock and bound device driver). Only the
strongest signal per candidate/family contributes to its score, so repeated
firmware fields and many Virtio devices cannot produce artificial certainty.
Candidate ordering is deterministic; close competing candidates produce an
undetermined result with a conflict reason.

Virtio alone is generic guest-compatible evidence. CPU hypervisor flags can
indicate an unknown hypervisor. VMX, SVM and /dev/kvm visibility are recorded
separately as host-capability indicators, not proof of bare metal. Container
markers remain separate from hypervisor signals, which might describe an
enclosing environment. Paravirtual interfaces can be emulated by more than
one hypervisor. Confidence is a heuristic from 0 to 95, never a calibrated
probability, trusted identity, or attestation.

Individual finding statuses are **observed**, **absent**, **unavailable**
and **skipped**. Observed means the described data or metadata was collected;
absent means the path or field was not found in the inspection tree, not
that the hardware capability cannot exist. Unavailable includes permissions,
refused file types, malformed or oversized evidence and canceled probes.
Skipped means deliberate omission. Modules with no observed evidence are
marked unavailable (unless fully skipped); modules with some unavailable
evidence are partial. A complete module may still have missing optional paths.

### Offline and safety boundaries

The offline implementation uses Go's descriptor-rooted `os.Root` operations.
Traversal and symlink escapes are rejected, including absolute symlinks in
an offline snapshot. Relative sysfs links within the root can be inspected.
Offline service probing is disabled and offline hostname, OS and kernel
information come only from the selected tree. Offline architecture is
reported as unknown rather than substituting the collector architecture.

Reads reject non-regular objects and use nonblocking open plus a descriptor
type check. Device and transport evidence uses metadata only. Reads are
limited to 64 KiB per file (4 MiB for /proc/cpuinfo), directories to 8,192
entries, retained evidence to 50,000 findings and 8 MiB of raw finding data.
The collector deadline bounds cooperative work and subprocesses; like other
sysfs/procfs tools, it cannot guarantee interruption of blocked kernel I/O.

Use a trusted, quiescent filesystem snapshot. Root confinement is not a
sandbox against hostile bind mounts, hard-linked content or concurrent
privileged modification of the inspected tree. Hardware information can
change while gathering evidence; collection is not an atomic system snapshot.

## Stable fingerprints and drift

JSON schema 2 exposes the requested module scope, collection state,
classification candidates and evidence, findings, and (where enough stable
evidence was collected) a SHA-256 fingerprint. The canonical fingerprint
covers the sorted stable finding module/key/value/status tuples, normalized
scope, OS, kernel and architecture. Timestamp, hostname, uptime, RTC,
service states, live carrier/operstate and changing memory counters are
excluded. The service-probe setting is still part of the comparable scope.

The fingerprint is an inventory of visible evidence, not a cryptographic
machine identity or assurance that the evidence is genuine. Partial
fingerprints are explicitly paired with the partial state; availability
changes can alter the fingerprint.

Comparison verifies the stable fingerprint where present; it distinguishes
adds, removals, value changes and status changes. Different module, root-mode,
redaction or service settings cannot silently be compared. Partial reports
can be compared, with a warning about evidence availability. Old schema 1
reports can be compared with one another, provided there are no duplicate
keys and their observed module scopes match. Their original scope and
fingerprints were not verifiable, and old aggregated fields can contain
volatile data. Re-collect both snapshots for cross-version comparisons.

Output files are atomically replaced with mode 0600; output symlinks and
comparison input aliases are refused. Reports may contain sensitive system
metadata. The redaction option covers only hostname and MAC addresses, not
all hardware and path information. Review reports before publishing; CSV
exports preserve raw metadata strings, so treat untrusted values as text if
opening them in spreadsheet software.

## Source layout

| File | Responsibility |
| --- | --- |
| main.go | CLI, validation, cancellation, execution status |
| model.go | Findings, report scope, collection accounting |
| filesystem.go | Root-confined bounded reads and metadata probes |
| classify.go | Evidence-family scoring and deterministic decisions |
| identity.go | Firmware identity, metadata and environment detection |
| cpu.go | CPU flags, lists, and topology |
| devices.go | Virtio, clocks, storage, network and NUMA |
| security.go | Security indicators and integration metadata |
| service.go | Bounded systemctl execution |
| drift.go | Stable fingerprints, report validation and comparison |
| output.go | Text, JSON and CSV rendering, atomic output |
| fingerprint_test.go | Regression tests and synthetic offline fixtures |

## Validation

```bash
make test
make vet
go test -cover ./...
```

The automated suite uses synthetic filesystem trees and a fixture service
command. It does not open real guest-agent endpoints, modify the native
filesystem configuration, or require elevated privileges.

## License

GNU General Public License, version 3 or (at your option) any later version.
See LICENSE.
