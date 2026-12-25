// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

func (i *Inspector) metadata() {
	if i.opts.Redact {
		i.report.Hostname = "[redacted]"
	} else if i.fs.live {
		i.report.Hostname, _ = os.Hostname()
	} else {
		i.report.Hostname = i.fs.read(i.ctx, "/etc/hostname").Value
	}
	if i.report.Hostname == "" {
		i.report.Hostname = "unknown"
	}
	i.report.OS = "unknown"
	osRelease := i.fs.read(i.ctx, "/etc/os-release")
	if osRelease.Status != observed {
		osRelease = i.fs.read(i.ctx, "/usr/lib/os-release")
	}
	if v := parseOSRelease(osRelease.Value)["PRETTY_NAME"]; v != "" {
		i.report.OS = v
	}
	i.report.Kernel = i.fs.read(i.ctx, "/proc/sys/kernel/osrelease").Value
	if i.report.Kernel == "" {
		i.report.Kernel = "unknown"
	}
	i.report.Architecture = "unknown"
	if i.fs.live {
		i.report.Architecture = runtime.GOARCH
	}
}

// Do not evaluate shell substitutions or source an os-release file.
func parseOSRelease(raw string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			if v, err := strconv.Unquote(value); err == nil {
				value = v
			} else {
				value = strings.Trim(value, "\"")
			}
		} else if strings.HasPrefix(value, "'") {
			value = strings.Trim(value, "'")
		}
		m[strings.TrimSpace(key)] = value
	}
	return m
}

func (i *Inspector) identity() {
	const m = "identity"
	values := map[string]string{}
	for _, key := range []string{"sys_vendor", "product_name", "product_version", "board_vendor", "bios_vendor", "bios_version", "chassis_type"} {
		path := "/sys/class/dmi/id/" + key
		v := i.file(m, key, path, false)
		values[key] = v
		if family := vendorFromText(v); family != "" {
			i.signal(family, "firmware", 45, path)
		}
	}
	// Microsoft also manufactures physical hardware. Match the VM product
	// signature in combination with the vendor instead of vendor alone.
	if strings.Contains(strings.ToLower(values["sys_vendor"]), "microsoft") &&
		strings.EqualFold(strings.TrimSpace(values["product_name"]), "virtual machine") {
		i.signal("Hyper-V", "firmware", 45, "DMI vendor and product")
	} else if strings.EqualFold(values["product_name"], "virtual machine") {
		i.genericSignal("generic virtual-machine DMI product")
	}
	if v := i.file(m, "sys_hypervisor", "/sys/hypervisor/type", false); v != "" {
		if family := vendorFromText(v); family != "" {
			i.signal(family, "hypervisor-interface", 60, "/sys/hypervisor/type")
		} else {
			i.genericSignal("hypervisor sysfs type observed")
		}
	}
	path := "/proc/device-tree/hypervisor/compatible"
	p := i.fs.read(i.ctx, path)
	p.Value = strings.Trim(strings.ReplaceAll(p.Value, "\x00", ","), ",")
	if v := i.record(m, "device_tree_hypervisor", path, p, false); v != "" {
		if family := vendorFromText(v); family != "" {
			i.signal(family, "hypervisor-interface", 60, path)
		} else {
			i.genericSignal("device-tree hypervisor node observed")
		}
	}
}

func (i *Inspector) environment() {
	const m = "environment"
	path := "/run/systemd/container"
	if v := i.file(m, "systemd_container", path, false); v != "" {
		i.container[path] = true
		i.containerType[compact(v)] = true
	}
	for _, marker := range []struct{ path, kind, key string }{
		{"/.dockerenv", "docker", "docker_marker"},
		{"/run/.containerenv", "podman-compatible", "containerenv_marker"},
	} {
		if i.exists(m, marker.key, marker.path) {
			i.container[marker.path] = true
			i.containerType[marker.kind] = true
		}
	}
	// Store a categorical summary rather than raw cgroup paths containing
	// container IDs or user slice names. cgroup v2 may hide all ancestry.
	for _, entry := range []struct{ path, key string }{
		{"/proc/1/cgroup", "pid1_cgroup"}, {"/proc/self/cgroup", "self_cgroup"},
	} {
		p := i.fs.read(i.ctx, entry.path)
		if p.Status == observed {
			kinds := containerCgroups(p.Value)
			if len(kinds) > 0 {
				for _, k := range kinds {
					i.containerType[k] = true
				}
				i.container[entry.path] = true
				p.Value = strings.Join(kinds, ", ")
			} else {
				p.Value = "no recognized container marker"
			}
		}
		i.record(m, entry.key, entry.path, p, false)
	}
	if i.exists(m, "kvm_device", "/dev/kvm") {
		i.capability("/dev/kvm visible")
	}
}

func containerCgroups(raw string) []string {
	kinds := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		for _, component := range strings.Split(strings.ToLower(parts[2]), "/") {
			switch {
			case component == "docker", strings.HasPrefix(component, "docker-"):
				kinds["docker"] = true
			case strings.HasPrefix(component, "libpod-"), component == "libpod":
				kinds["podman-compatible"] = true
			case component == "lxc", strings.HasPrefix(component, "lxc."), strings.HasPrefix(component, "lxc-"):
				kinds["lxc"] = true
			case strings.HasPrefix(component, "kubepods"):
				kinds["kubernetes workload"] = true
			}
		}
	}
	return sortedSet(kinds)
}
