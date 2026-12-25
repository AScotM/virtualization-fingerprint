// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"strings"
)

func (i *Inspector) security() {
	const m = "security"
	for _, entry := range []struct{ key, path string }{
		{"lockdown", "/sys/kernel/security/lockdown"},
		{"lsm", "/sys/kernel/security/lsm"},
		{"ksm.run", "/sys/kernel/mm/ksm/run"},
		{"thp.enabled", "/sys/kernel/mm/transparent_hugepage/enabled"},
		{"kvm_intel.nested", "/sys/module/kvm_intel/parameters/nested"},
		{"kvm_amd.nested", "/sys/module/kvm_amd/parameters/nested"},
		{"kvm_intel.ept", "/sys/module/kvm_intel/parameters/ept"},
		{"kvm_amd.npt", "/sys/module/kvm_amd/parameters/npt"},
		{"efi.fw_platform_size", "/sys/firmware/efi/fw_platform_size"},
		{"selinux.enforce", "/sys/fs/selinux/enforce"},
	} {
		i.file(m, entry.key, entry.path, false)
	}
	for _, entry := range []struct{ key, path string }{
		{"tdx.firmware", "/sys/firmware/tdx"},
		{"tsm.configfs", "/sys/kernel/config/tsm"},
		{"sev.firmware", "/sys/firmware/sev"},
		{"sev.guest_device", "/dev/sev-guest"},
		{"tdx.guest_device", "/dev/tdx-guest"},
		{"tpm.rm0", "/dev/tpmrm0"},
		{"efi.variables", "/sys/firmware/efi/efivars"},
		{"kvm.device", "/dev/kvm"},
	} {
		p := i.fs.presence(i.ctx, entry.path)
		if p.Status == observed {
			p.Detail = "presence only; no device interaction, attestation or isolation claim"
		}
		i.record(m, entry.key, entry.path, p, false)
		if entry.key == "kvm.device" && p.Status == observed {
			i.capability("/dev/kvm visible")
		}
	}
	base := "/sys/devices/system/cpu/vulnerabilities"
	names := i.directory(m, "mitigations.count", base)
	for _, name := range names {
		i.file(m, "mitigation."+keyPart(name), base+"/"+name, false)
		// Preserve the kernel's own text; don't interpret mitigation status
		// as a comprehensive vulnerability assessment.
	}
	base = "/sys/kernel/iommu_groups"
	names = i.directory(m, "iommu.groups", base)
	for _, name := range names {
		if !numbered(name, "") {
			continue
		}
		i.directory(m, "iommu.group."+name+".devices", base+"/"+name+"/devices")
	}
}

// A service probe indicates integration availability, not hypervisor type.
// It intentionally never reads guest-agent transport character devices.
func (i *Inspector) integration() {
	const m = "integration"
	for _, service := range []string{"qemu-guest-agent", "spice-vdagentd", "vmtoolsd", "VBoxService", "vboxservice", "systemd-timesyncd"} {
		key := "service." + service
		if !i.report.Scope.Services {
			i.add(m, key, "", skipped, "systemctl show", "service probing disabled or offline root", true)
			continue
		}
		p := probeService(i.ctx, service)
		i.record(m, key, "systemctl show "+service+".service", p, true)
	}
	for _, entry := range []struct{ key, path string }{
		{"qemu_agent_port", "/dev/virtio-ports/org.qemu.guest_agent.0"},
		{"spice_port", "/dev/virtio-ports/com.redhat.spice.0"},
		{"vport0p1", "/dev/vport0p1"},
		{"vsock", "/dev/vsock"},
	} {
		i.exists(m, entry.key, entry.path)
	}
	base := "/sys/class/virtio-ports"
	names := i.directory(m, "virtio_ports.count", base)
	for _, name := range names {
		// sysfs name is metadata, unlike the corresponding /dev endpoint.
		i.file(m, "port."+keyPart(name)+".name", base+"/"+name+"/name", false)
	}
}

// Recognize service status fields without exporting raw D-Bus diagnostics.
func parseServiceStatus(raw string) Probe {
	allowedLoad := map[string]bool{"loaded": true, "not-found": true, "masked": true, "error": true, "bad-setting": true, "stub": true, "merged": true}
	allowedActive := map[string]bool{"active": true, "inactive": true, "failed": true, "activating": true, "deactivating": true, "reloading": true, "maintenance": true, "refreshing": true}
	load, active := "", ""
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "LoadState":
			load = value
		case "ActiveState":
			active = value
		}
	}
	if !allowedLoad[load] || !allowedActive[active] {
		return Probe{Status: unavailable, Detail: "systemctl did not return recognizable unit status"}
	}
	return Probe{Status: observed, Value: "load=" + load + " active=" + active}
}
