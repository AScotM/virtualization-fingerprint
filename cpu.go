// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"strconv"
	"strings"
)

type CPUInfo struct {
	Processors  []string
	Vendors     []string
	Models      []string
	FlagRecords int
	FlagCounts  map[string]int
}

// Parse explicit processor records rather than treating every paragraph as a
// logical CPU. ARM and x86 both use a lowercase processor index; other
// fields vary by architecture.
func parseCPUInfo(raw string) CPUInfo {
	processors, vendors, models := map[string]bool{}, map[string]bool{}, map[string]bool{}
	result := CPUInfo{FlagCounts: map[string]int{}}
	var record map[string]bool
	hasFlags := false
	flush := func() {
		if hasFlags {
			result.FlagRecords++
			for flag := range record {
				result.FlagCounts[flag]++
			}
		}
		record = map[string]bool{}
		hasFlags = false
	}
	record = map[string]bool{}
	processorSeen := false
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			processorSeen = false
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "processor":
			if _, err := strconv.ParseUint(value, 10, 32); err == nil {
				if processorSeen {
					flush()
				}
				processorSeen = true
				processors[value] = true
			}
		case "vendor_id", "CPU implementer":
			if value != "" {
				vendors[value] = true
			}
		case "model name", "Processor", "Hardware", "cpu":
			if value != "" {
				models[value] = true
			}
		case "flags", "Features":
			hasFlags = true
			for _, f := range strings.Fields(value) {
				record[strings.ToLower(f)] = true
			}
		}
	}
	flush()
	result.Processors = sortedSet(processors)
	result.Vendors = sortedSet(vendors)
	result.Models = sortedSet(models)
	return result
}

// cpuListCount handles Linux's range list without allocating one entry per
// CPU. Reject malformed, overlapping or unsorted ranges.
func cpuListCount(value string) (int, error) {
	if value == "" {
		return 0, fmt.Errorf("empty CPU mask")
	}
	count := 0
	var last int64 = -1
	for _, part := range strings.Split(value, ",") {
		first, end, hasRange := strings.Cut(strings.TrimSpace(part), "-")
		lo, err := strconv.ParseInt(first, 10, 32)
		if err != nil || lo < 0 || lo <= last {
			return 0, fmt.Errorf("invalid CPU list")
		}
		hi := lo
		if hasRange {
			hi, err = strconv.ParseInt(end, 10, 32)
			if err != nil || hi < lo {
				return 0, fmt.Errorf("invalid CPU range")
			}
		}
		if hi-lo+1 > 1_000_000 || count+int(hi-lo+1) > 1_000_000 {
			return 0, fmt.Errorf("CPU count exceeds limit")
		}
		count += int(hi - lo + 1)
		last = hi
	}
	return count, nil
}

func (i *Inspector) cpu() {
	const m = "cpu"
	raw := i.fs.read(i.ctx, "/proc/cpuinfo")
	info := parseCPUInfo(raw.Value)
	online := i.file(m, "online", "/sys/devices/system/cpu/online", false)
	if len(info.Processors) > 0 {
		i.value(m, "logical_cpus", strconv.Itoa(len(info.Processors)), "/proc/cpuinfo", "unique numeric processor records", false)
	} else if count, err := cpuListCount(online); err == nil {
		i.value(m, "logical_cpus", strconv.Itoa(count), "/sys/devices/system/cpu/online", "online CPU mask", false)
	} else {
		i.add(m, "logical_cpus", "", unavailable, "/proc/cpuinfo and sysfs", "no parseable processor count", false)
	}
	if raw.Status != observed {
		i.record(m, "cpuinfo", "/proc/cpuinfo", raw, false)
	} else {
		i.value(m, "cpuinfo", "parsed", "/proc/cpuinfo", "raw contents not exported", false)
	}
	for _, entry := range []struct {
		key    string
		values []string
	}{
		{"cpu_vendors", info.Vendors}, {"models", info.Models},
	} {
		if len(entry.values) > 0 {
			i.value(m, entry.key, strings.Join(entry.values, " | "), "/proc/cpuinfo", "", false)
		} else {
			i.add(m, entry.key, "", unavailable, "/proc/cpuinfo", "field not available", false)
		}
	}
	for _, f := range []string{"hypervisor", "vmx", "svm", "tsc", "constant_tsc", "nonstop_tsc", "invtsc", "tsc_deadline_timer", "x2apic", "pcid", "aes", "rdrand", "rdseed", "pdpe1gb", "ept", "npt", "sev", "sev_es", "sev_snp", "tdx", "virt_ssbd"} {
		count := info.FlagCounts[f]
		if info.FlagRecords == 0 {
			i.add(m, "flag."+f, "", unavailable, "/proc/cpuinfo", "no parseable flags/Features records", false)
			continue
		}
		value := "not listed"
		if count == info.FlagRecords {
			value = "present"
		} else if count > 0 {
			value = fmt.Sprintf("mixed (%d/%d)", count, info.FlagRecords)
		}
		detail := fmt.Sprintf("%d of %d supplied flag records; not a hardware capability guarantee", count, info.FlagRecords)
		i.value(m, "flag."+f, value, "/proc/cpuinfo", detail, false)
	}
	if info.FlagCounts["hypervisor"] > 0 {
		i.genericSignal("CPU hypervisor flag observed")
	}
	if info.FlagCounts["vmx"] > 0 {
		i.capability("Intel VMX flag exposed")
	}
	if info.FlagCounts["svm"] > 0 {
		i.capability("AMD SVM flag exposed")
	}
	for _, entry := range []struct{ key, path string }{
		{"possible", "/sys/devices/system/cpu/possible"},
		{"present", "/sys/devices/system/cpu/present"},
		{"smt.active", "/sys/devices/system/cpu/smt/active"},
		{"smt.control", "/sys/devices/system/cpu/smt/control"},
		{"isolated", "/sys/devices/system/cpu/isolated"},
		{"nohz_full", "/sys/devices/system/cpu/nohz_full"},
	} {
		i.file(m, entry.key, entry.path, false)
	}
	// Numeric CPU topology attributes, limited by the directory reader.
	names := i.directory(m, "topology.entries", "/sys/devices/system/cpu")
	packages, cores := map[string]bool{}, map[string]bool{}
	for _, name := range names {
		if !numbered(name, "cpu") {
			continue
		}
		base := "/sys/devices/system/cpu/" + name + "/topology/"
		pkg := i.fs.read(i.ctx, base+"physical_package_id")
		core := i.fs.read(i.ctx, base+"core_id")
		if pkg.Status == observed && pkg.Value != "" && pkg.Value != "-1" {
			packages[pkg.Value] = true
			if core.Status == observed && core.Value != "" && core.Value != "-1" {
				cores[pkg.Value+"/"+core.Value] = true
			}
		}
	}
	if len(packages) > 0 {
		i.value(m, "topology.packages", strconv.Itoa(len(packages)), "/sys/devices/system/cpu/*/topology", "distinct visible package IDs", false)
	}
	if len(cores) > 0 {
		i.value(m, "topology.cores", strconv.Itoa(len(cores)), "/sys/devices/system/cpu/*/topology", "distinct package/core ID pairs", false)
	}
}

func numbered(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	s := strings.TrimPrefix(name, prefix)
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
