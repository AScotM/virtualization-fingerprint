// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

var testTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func fixtureWrite(t *testing.T, root, path, value string) {
	t.Helper()
	p := filepath.Join(root, strings.TrimPrefix(path, "/"))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func fixtureDir(t *testing.T, root, path string) string {
	t.Helper()
	p := filepath.Join(root, strings.TrimPrefix(path, "/"))
	if err := os.MkdirAll(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for path, value := range files {
		fixtureWrite(t, root, path, value)
	}
	return root
}

func inspectFixture(t *testing.T, root, module string, redact bool) Report {
	t.Helper()
	fs, err := openProbeFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	i := newInspector(context.Background(), fs, Options{Command: module, Root: root, Redact: redact}, testTime)
	report := i.collect()
	if i.internalError != nil {
		t.Fatal(i.internalError)
	}
	if err := validateReport(report); err != nil {
		t.Fatal(err)
	}
	return report
}

func lookup(t *testing.T, r Report, module, key string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Module == module && f.Key == key {
			return f
		}
	}
	t.Fatalf("finding missing: %s/%s", module, key)
	return Finding{}
}

func TestOfflineRootConfinesAbsoluteAndRelativeSymlinks(t *testing.T) {
	outside := fixture(t, map[string]string{"secret": "not inside"})
	root := fixture(t, map[string]string{"sys/devices/dmi/id/sys_vendor": "QEMU"})
	dir := fixtureDir(t, root, "sys/class/dmi")
	if err := os.Symlink("../../devices/dmi/id", filepath.Join(dir, "id")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "absolute")); err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel(root, filepath.Join(outside, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(relative, filepath.Join(root, "relative")); err != nil {
		t.Fatal(err)
	}
	fs, err := openProbeFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if p := fs.read(context.Background(), "/sys/class/dmi/id/sys_vendor"); p.Status != observed || p.Value != "QEMU" {
		t.Fatalf("internal link: %#v", p)
	}
	for _, path := range []string{"/absolute", "/relative", "/../secret"} {
		if p := fs.read(context.Background(), path); p.Status == observed {
			t.Fatalf("escaped root: %s %#v", path, p)
		}
	}
}

func TestFIFORejectedButIntegrationUsesPresence(t *testing.T) {
	root := fixture(t, nil)
	dir := fixtureDir(t, root, "dev/virtio-ports")
	path := filepath.Join(dir, "org.qemu.guest_agent.0")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	fs, err := openProbeFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	i := newInspector(ctx, fs, Options{Command: "integration"}, testTime)
	done := make(chan Report, 1)
	go func() { done <- i.collect() }()
	select {
	case r := <-done:
		f := lookup(t, r, "integration", "qemu_agent_port")
		if f.Status != observed || f.Value != "named pipe present" {
			t.Fatalf("unexpected presence: %#v", f)
		}
	case <-ctx.Done():
		t.Fatal("integration blocked on a transport endpoint")
	}
	if p := fs.read(ctx, "/dev/virtio-ports/org.qemu.guest_agent.0"); p.Status != unavailable {
		t.Fatalf("device-like file accepted: %#v", p)
	}
}

func TestProbeLimits(t *testing.T) {
	root := fixture(t, map[string]string{"large": strings.Repeat("x", maxProbeBytes+1)})
	fs, err := openProbeFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if p := fs.read(context.Background(), "/large"); p.Status != unavailable || !strings.Contains(p.Detail, "limit") {
		t.Fatalf("%#v", p)
	}
	if p := fs.read(context.Background(), "/missing"); p.Status != absent {
		t.Fatalf("%#v", p)
	}
	if p := fs.presence(context.Background(), "/large"); p.Status != observed {
		t.Fatalf("%#v", p)
	}
}

func TestOfflineMetadataDoesNotUseCollectorHostnameOrArchitecture(t *testing.T) {
	root := fixture(t, map[string]string{
		"etc/hostname": "fixture-host", "etc/os-release": "PRETTY_NAME=\"Fixture Linux\"",
		"proc/sys/kernel/osrelease": "fixture-kernel", "sys/class/dmi/id/sys_vendor": "QEMU",
	})
	r := inspectFixture(t, root, "identity", false)
	if r.Hostname != "fixture-host" || r.OS != "Fixture Linux" || r.Kernel != "fixture-kernel" || r.Architecture != "unknown" || r.Scope.Services {
		t.Fatalf("%#v", r)
	}
}

func TestHypervisorFlagWithoutVendor(t *testing.T) {
	root := fixture(t, map[string]string{"proc/cpuinfo": "processor: 0\nvendor_id: GenuineIntel\nmodel name: Fixture\nflags: vmx hypervisor\n"})
	r := inspectFixture(t, root, "cpu", false)
	if r.Hypervisor != "unknown hypervisor" || r.Confidence != 25 || r.Classification.Environment != "guest evidence" {
		t.Fatalf("%#v", r.Classification)
	}
	if len(r.Classification.HostCapabilities) != 1 {
		t.Fatal("VMX exposure not retained")
	}
}

func TestVirtioDeviceCountDoesNotImplyKVM(t *testing.T) {
	root := fixture(t, nil)
	for n := 0; n < 24; n++ {
		fixtureWrite(t, root, fmt.Sprintf("sys/bus/virtio/devices/virtio%d/device", n), "0x0001")
	}
	r := inspectFixture(t, root, "virtio", false)
	if r.Hypervisor != "undetermined" || r.Confidence != 0 || len(r.Classification.Candidates) != 0 {
		t.Fatalf("%#v", r.Classification)
	}
	if lookup(t, r, "virtio", "count").Value != "24" {
		t.Fatal("device count wrong")
	}
}

func TestConflictingVendorSignalsAreDeterministic(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/class/dmi/id/sys_vendor": "QEMU", "sys/class/dmi/id/product_name": "VMware",
	})
	for n := 0; n < 30; n++ {
		r := inspectFixture(t, root, "identity", false)
		if r.Hypervisor != "undetermined" || r.Confidence != 0 || !strings.Contains(r.Classification.Reason, "conflicting") {
			t.Fatalf("%#v", r.Classification)
		}
		got := r.Classification.Candidates
		if len(got) != 2 || got[0].Name != "KVM/QEMU" || got[1].Name != "VMware" {
			t.Fatalf("nondeterministic order: %#v", got)
		}
	}
}

func TestRepeatedFirmwareEvidenceCapped(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/class/dmi/id/sys_vendor": "QEMU", "sys/class/dmi/id/product_name": "KVM",
		"sys/class/dmi/id/board_vendor": "QEMU", "sys/class/dmi/id/bios_vendor": "QEMU",
	})
	r := inspectFixture(t, root, "identity", false)
	if r.Hypervisor != "KVM/QEMU" || r.Confidence != 45 || len(r.Classification.Signals) != 1 {
		t.Fatalf("%#v", r.Classification)
	}
}

func TestMicrosoftFirmwareRequiresSpecificVMProduct(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/class/dmi/id/sys_vendor": "Microsoft Corporation", "sys/class/dmi/id/product_name": "Surface",
	})
	r := inspectFixture(t, root, "identity", false)
	if r.Hypervisor != "undetermined" {
		t.Fatal(r.Classification)
	}
	fixtureWrite(t, root, "sys/class/dmi/id/product_name", "Virtual Machine")
	r = inspectFixture(t, root, "identity", false)
	if r.Hypervisor != "Hyper-V" {
		t.Fatal(r.Classification)
	}
}

func TestAvailableClockIsNotGuestEvidence(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/devices/system/clocksource/clocksource0/current_clocksource":   "tsc",
		"sys/devices/system/clocksource/clocksource0/available_clocksource": "tsc kvm-clock xen",
	})
	r := inspectFixture(t, root, "clock", false)
	if r.Hypervisor != "undetermined" || r.Confidence != 0 {
		t.Fatal(r.Classification)
	}
}

func TestIndependentSignalsAndContainerSeparated(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/class/dmi/id/sys_vendor":                                     "QEMU",
		"sys/devices/system/clocksource/clocksource0/current_clocksource": "kvm-clock",
		"run/systemd/container":                                           "podman",
		"proc/1/cgroup":                                                   "0::/libpod-abcd.scope",
		"dev/kvm":                                                         "",
	})
	r := inspectFixture(t, root, "report", false)
	c := r.Classification
	if c.Hypervisor != "KVM/QEMU" || c.Confidence != 90 || c.Environment != "container evidence" || !strings.Contains(c.Container, "podman") || !strings.Contains(c.Reason, "enclosing") {
		t.Fatalf("%#v", c)
	}
}

func TestCPUParsingProcessorRecordsAndMixedFlags(t *testing.T) {
	raw := "processor: 0\nflags: vmx hypervisor vmx\nvendor_id: GenuineIntel\n\nprocessor: 1\nflags: svm\n\nHardware: fixture\n"
	info := parseCPUInfo(raw)
	if len(info.Processors) != 2 || info.FlagRecords != 2 || info.FlagCounts["vmx"] != 1 || info.FlagCounts["svm"] != 1 {
		t.Fatalf("%#v", info)
	}
	root := fixture(t, map[string]string{"proc/cpuinfo": raw})
	r := inspectFixture(t, root, "cpu", false)
	if lookup(t, r, "cpu", "logical_cpus").Value != "2" || lookup(t, r, "cpu", "flag.vmx").Value != "mixed (1/2)" {
		t.Fatal("CPU aggregation wrong")
	}
}

func TestCPUListParser(t *testing.T) {
	for _, test := range []struct {
		input string
		want  int
		bad   bool
	}{
		{"0-3,6,9-10", 7, false}, {"0", 1, false}, {"", 0, true}, {"0-3,3-4", 0, true}, {"9-2", 0, true}, {"-1", 0, true}, {"0-99999999", 0, true},
	} {
		got, err := cpuListCount(test.input)
		if (err != nil) != test.bad || (!test.bad && got != test.want) {
			t.Fatalf("%q: %d %v", test.input, got, err)
		}
	}
}

func TestDistinctNestedVirtualizationFindings(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/module/kvm_intel/parameters/nested": "Y", "sys/module/kvm_amd/parameters/nested": "N",
	})
	a := inspectFixture(t, root, "security", false)
	if lookup(t, a, "security", "kvm_intel.nested").Value != "Y" || lookup(t, a, "security", "kvm_amd.nested").Value != "N" {
		t.Fatal("nested values overwritten")
	}
	fixtureWrite(t, root, "sys/module/kvm_intel/parameters/nested", "N")
	b := inspectFixture(t, root, "security", false)
	diff, err := compareReports(a, b, false)
	if err != nil || len(diff.Changes) != 1 || diff.Changes[0].Key != "kvm_intel.nested" {
		t.Fatalf("%#v %v", diff, err)
	}
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("stable drift did not change hash")
	}
}

func TestStorageSizeAndNetworkRedaction(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/block/vda/size":                     "41943040",
		"sys/block/vda/queue/logical_block_size": "4096",
		"sys/class/net/eth0/address":             "00:11:22:33:44:55",
		"sys/class/net/eth0/mtu":                 "1500",
		"sys/class/net/eth0/operstate":           "up",
	})
	fixtureDir(t, root, "sys/class/net/eth0/queues/rx-0")
	fixtureDir(t, root, "sys/class/net/eth0/queues/tx-0")
	storage := inspectFixture(t, root, "storage", false)
	if lookup(t, storage, "storage", "vda.capacity_bytes").Value != "21474836480" {
		t.Fatal("kernel sector conversion incorrect")
	}
	if storage.Hypervisor != "undetermined" {
		t.Fatal("device naming is not vendor evidence")
	}
	network := inspectFixture(t, root, "network", true)
	if lookup(t, network, "network", "eth0.address").Value != "[redacted]" || network.Hostname != "[redacted]" {
		t.Fatal("redaction failed")
	}
	if lookup(t, network, "network", "eth0.rx_queues").Value != "1" {
		t.Fatal("queue count incorrect")
	}
	if !lookup(t, network, "network", "eth0.operstate").Volatile {
		t.Fatal("operstate should be volatile")
	}
}

func TestCapacityOverflowAndKeyEncoding(t *testing.T) {
	if _, err := capacityBytes("18446744073709551615"); err == nil {
		t.Fatal("overflow accepted")
	}
	if keyPart("eth0.1") != "eth0%2E1" || keyPart("eth0%2E1") == "eth0%2E1" {
		t.Fatal("ambiguous device key encoding")
	}
}

func TestVolatileDriftAndFingerprint(t *testing.T) {
	root := fixture(t, map[string]string{
		"sys/devices/system/clocksource/clocksource0/current_clocksource": "tsc",
		"proc/uptime": "100 200", "proc/driver/rtc": "rtc_time : 01:00:00",
		"etc/hostname": "first",
	})
	a := inspectFixture(t, root, "clock", false)
	fixtureWrite(t, root, "proc/uptime", "101 201")
	fixtureWrite(t, root, "proc/driver/rtc", "rtc_time : 01:00:01")
	fixtureWrite(t, root, "etc/hostname", "second")
	b := inspectFixture(t, root, "clock", false)
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint {
		t.Fatal("volatile measurements changed stable hash")
	}
	diff, err := compareReports(a, b, false)
	if err != nil || len(diff.Changes) != 0 {
		t.Fatalf("%#v %v", diff, err)
	}
	diff, err = compareReports(a, b, true)
	if err != nil || len(diff.Changes) != 3 {
		t.Fatalf("%#v %v", diff, err)
	}
}

func TestFingerprintCanonicalOrderAndTampering(t *testing.T) {
	root := fixture(t, map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU", "sys/class/dmi/id/product_name": "KVM"})
	r := inspectFixture(t, root, "identity", false)
	for a, b := 0, len(r.Findings)-1; a < b; a, b = a+1, b-1 {
		r.Findings[a], r.Findings[b] = r.Findings[b], r.Findings[a]
	}
	if reportFingerprint(r) != r.Fingerprint {
		t.Fatal("finding order altered fingerprint")
	}
	r.Findings[0].Value += "changed"
	if validateReport(r) == nil {
		t.Fatal("tampered stable report accepted")
	}
}

func TestStatusOnlyDriftAndScopeMismatch(t *testing.T) {
	root := fixture(t, map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU"})
	a := inspectFixture(t, root, "identity", false)
	b := a
	b.Findings = append([]Finding{}, a.Findings...)
	for k := range b.Findings {
		if b.Findings[k].Key == "product_name" {
			b.Findings[k].Status = unavailable
		}
	}
	b.State = "partial"
	b.Fingerprint = reportFingerprint(b)
	diff, err := compareReports(a, b, false)
	if err != nil || diff.Changed != 1 || diff.Changes[0].Before.Status != absent || diff.Changes[0].After.Status != unavailable {
		t.Fatalf("%#v %v", diff, err)
	}
	if len(diff.Warnings) == 0 {
		t.Fatal("partial report warning missing")
	}
	c := inspectFixture(t, root, "identity", true)
	if _, err = compareReports(a, c, false); err == nil {
		t.Fatal("redaction scope mismatch accepted")
	}
}

func TestLegacyDuplicateAndCompatibility(t *testing.T) {
	a := Report{Schema: 1, Findings: []Finding{
		{Module: "clock", Key: "uptime", Value: "12", Status: observed},
	}}
	b := a
	b.Findings = append([]Finding{}, a.Findings...)
	b.Findings[0].Value = "20"
	diff, err := compareReports(a, b, false)
	if err != nil || len(diff.Changes) != 0 || len(diff.Warnings) != 1 {
		t.Fatalf("%#v %v", diff, err)
	}
	b.Findings = append(b.Findings, b.Findings[0])
	if _, err = compareReports(a, b, false); err == nil {
		t.Fatal("legacy duplicate silently overwritten")
	}
}

func TestModuleScopeAndSchemaCompatibility(t *testing.T) {
	root := fixture(t, map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU", "proc/uptime": "2 3"})
	a := inspectFixture(t, root, "identity", false)
	b := inspectFixture(t, root, "clock", false)
	if _, err := compareReports(a, b, false); err == nil {
		t.Fatal("different module scopes accepted")
	}
	b.Schema = 1
	if _, err := compareReports(a, b, false); err == nil {
		t.Fatal("cross-schema comparison accepted")
	}
}

func TestServiceParserAndBoundedOutput(t *testing.T) {
	if p := parseServiceStatus("LoadState=loaded\nActiveState=active\n"); p.Status != observed {
		t.Fatalf("%#v", p)
	}
	if p := parseServiceStatus("Failed to connect to bus"); p.Status != unavailable {
		t.Fatalf("%#v", p)
	}
	w := cappedWriter{limit: 3}
	n, err := w.Write([]byte("abcdef"))
	if err != nil || n != 6 || w.buffer.String() != "abc" || !w.truncated {
		t.Fatalf("%d %v %#v", n, err, w)
	}
}

func TestServiceProbeUsesRecognizedFields(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "systemctl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf 'LoadState=loaded\\nActiveState=active\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	p := probeService(context.Background(), "fixture")
	if p.Status != observed || p.Value != "load=loaded active=active" {
		t.Fatalf("%#v", p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p = probeService(ctx, "fixture"); p.Status != unavailable {
		t.Fatal("canceled service probe not respected")
	}
}

func TestAtomicOutputPermissionsAndFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report.json")
	if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	err := atomicOutput(path, func(w io.Writer) error { fmt.Fprint(w, "bad"); return errors.New("fixture failure") })
	if err == nil {
		t.Fatal("write error lost")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "original" {
		t.Fatal("old report was damaged")
	}
	if err = atomicOutput(path, func(w io.Writer) error { _, err := fmt.Fprint(w, "new"); return err }); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err = atomicOutput(link, func(w io.Writer) error { return nil }); err == nil {
		t.Fatal("symlink output accepted")
	}
	hardlink := filepath.Join(root, "hardlink")
	if err = os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	if !sameTarget(path, hardlink) {
		t.Fatal("hardlink alias not detected")
	}
}

func TestCLIOutputAndCompareExitCodes(t *testing.T) {
	root := fixture(t, map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU"})
	location := t.TempDir()
	before := filepath.Join(location, "before.json")
	after := filepath.Join(location, "after.json")
	var out, diagnostics bytes.Buffer
	exec := func(args ...string) int {
		return run(context.Background(), args, &out, &diagnostics, func() time.Time { return testTime })
	}
	if code := exec("identity", "-root", root, "-format", "json", "-output", before); code != 0 {
		t.Fatal(code, diagnostics.String())
	}
	fixtureWrite(t, root, "sys/class/dmi/id/sys_vendor", "VMware")
	if code := exec("identity", "-root", root, "-format", "json", "-output", after); code != 0 {
		t.Fatal(code, diagnostics.String())
	}
	if code := exec("compare", "-before", before, "-after", after, "-format", "json", "-fail-on-change"); code != 1 {
		t.Fatal(code, diagnostics.String())
	}
	var diff Comparison
	if err := json.Unmarshal(out.Bytes(), &diff); err != nil || diff.Changed != 1 {
		t.Fatalf("%#v %v", diff, err)
	}
	if code := exec("compare", "-before", before, "-after", after, "-output", before); code != 2 {
		t.Fatal("input overwrite allowed")
	}
	csvPath := filepath.Join(location, "report.csv")
	if code := exec("identity", "-root", root, "-format", "csv", "-output", csvPath); code != 0 {
		t.Fatal(code)
	}
	info, _ := os.Stat(csvPath)
	if info.Mode().Perm() != 0600 {
		t.Fatal("CSV report not private")
	}
}

func TestCancellationAndStrictMode(t *testing.T) {
	root := t.TempDir()
	var out, diagnostics bytes.Buffer
	now := func() time.Time { return testTime }
	if code := run(context.Background(), []string{"identity", "-root", root, "-strict", "-format", "json"}, &out, &diagnostics, now); code != 1 {
		t.Fatal(code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out.Reset()
	if code := run(ctx, []string{"report", "-root", root, "-format", "json"}, &out, &diagnostics, now); code != 2 {
		t.Fatal(code)
	}
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.State != "partial" || r.Fingerprint != "" {
		t.Fatalf("%#v %v", r, err)
	}
}

func TestCSVAndTextSafety(t *testing.T) {
	r := Report{Scope: Scope{Modules: []string{"identity"}}, Collection: map[string]ModuleStatus{}, Findings: []Finding{
		{Module: "identity", Key: "name", Value: "a\x1b[31m\nβ", Status: observed},
	}}
	var out bytes.Buffer
	if err := renderText(&out, r, false); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(out.String(), '\x1b') {
		t.Fatal("terminal control sequence retained")
	}
	out.Reset()
	if err := writeReportCSV(&out, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][2] != r.Findings[0].Value || !reflect.DeepEqual(rows[0], []string{"module", "key", "value", "status", "evidence", "detail", "volatile"}) {
		t.Fatalf("%#v %v", rows, err)
	}
}
