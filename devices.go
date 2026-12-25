// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

func (i *Inspector) virtio() {
	const m = "virtio"
	base := "/sys/bus/virtio/devices"
	names := i.directory(m, "count", base)
	if len(names) > 0 {
		i.genericSignal("virtio bus devices observed")
	}
	for _, name := range names {
		if i.ctx.Err() != nil {
			return
		}
		path := base + "/" + name
		for _, attr := range []string{"device", "vendor", "status", "modalias"} {
			i.file(m, keyPart(name)+"."+attr, path+"/"+attr, false)
		}
		driver := i.driver(m, keyPart(name)+".driver", path+"/driver")
		i.observeDriver(driver, path+"/driver")
	}
	// Module availability can indicate built-in support or loaded code, not
	// an actively used virtual device or a hypervisor identity.
	for _, mod := range []string{
		"virtio", "virtio_pci", "virtio_mmio", "virtio_net", "virtio_blk", "virtio_scsi",
		"virtio_balloon", "virtio_rng", "virtio_console", "virtio_gpu", "virtio_fs",
		"vdpa", "vhost", "vhost_net", "vhost_vsock", "vmw_balloon", "hv_vmbus",
		"xen_netfront", "vboxguest",
	} {
		i.exists(m, "module."+mod, "/sys/module/"+mod)
	}
}

func (i *Inspector) clock() {
	const m = "clock"
	base := "/sys/devices/system/clocksource/clocksource0/"
	current := i.file(m, "current_clocksource", base+"current_clocksource", false)
	// Available clocks only indicate support. Only the active clock is used
	// as an indicator, and paravirtual clock interfaces can be emulated.
	i.file(m, "available_clocksource", base+"available_clocksource", false)
	switch {
	case current == "kvm-clock":
		i.signal("KVM/QEMU", "clock", 45, base+"current_clocksource")
	case strings.HasPrefix(current, "hyperv_clocksource"):
		i.signal("Hyper-V", "clock", 35, base+"current_clocksource")
	case current == "xen", strings.HasPrefix(current, "xen-"):
		i.signal("Xen", "clock", 45, base+"current_clocksource")
	}
	i.file(m, "uptime", "/proc/uptime", true)
	i.file(m, "rtc", "/proc/driver/rtc", true)
	i.file(m, "current_clockevent", "/sys/devices/system/clockevents/clockevent0/current_device", false)
}

func capacityBytes(sectors string) (string, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(sectors), 10, 64)
	if err != nil || n > math.MaxUint64/512 {
		return "", fmt.Errorf("invalid sector count")
	}
	return strconv.FormatUint(n*512, 10), nil
}

func (i *Inspector) storage() {
	const m = "storage"
	base := "/sys/block"
	names := i.directory(m, "devices", base)
	for _, name := range names {
		if i.ctx.Err() != nil {
			return
		}
		path := base + "/" + name
		for _, attr := range []string{"device/model", "device/vendor", "queue/rotational", "queue/scheduler", "queue/logical_block_size", "queue/physical_block_size", "queue/discard_max_bytes", "queue/nr_requests", "removable", "ro"} {
			i.file(m, keyPart(name)+"."+strings.ReplaceAll(attr, "/", "."), path+"/"+attr, false)
		}
		if value := i.file(m, keyPart(name)+".size_sectors", path+"/size", false); value != "" {
			if bytes, err := capacityBytes(value); err == nil {
				i.value(m, keyPart(name)+".capacity_bytes", bytes, path+"/size", "512-byte kernel sectors", false)
			} else {
				i.add(m, keyPart(name)+".capacity_bytes", "", unavailable, path+"/size", "invalid sector count", false)
			}
		}
		driver := i.driver(m, keyPart(name)+".driver", path+"/device/driver")
		i.observeDriver(driver, path+"/device/driver")
	}
}

func (i *Inspector) network() {
	const m = "network"
	base := "/sys/class/net"
	names := i.directory(m, "interfaces", base)
	for _, name := range names {
		if i.ctx.Err() != nil {
			return
		}
		path := base + "/" + name
		for _, attr := range []string{"address", "type", "mtu", "operstate", "carrier", "device/vendor", "device/device", "device/numa_node"} {
			key := keyPart(name) + "." + strings.ReplaceAll(attr, "/", ".")

			// MAC addresses remain available by default for compatibility,
			// but the redacted scope never reads or exports their contents.
			if attr == "address" && i.opts.Redact {
				i.add(m, key, "[redacted]", skipped, path+"/"+attr, "redaction requested", false)
				continue
			}
			volatile := attr == "operstate" || attr == "carrier"
			i.file(m, key, path+"/"+attr, volatile)
		}
		driver := i.driver(m, keyPart(name)+".driver", path+"/device/driver")
		i.observeDriver(driver, path+"/device/driver")
		queues, status := i.fs.directory(i.ctx, path+"/queues")
		i.record(m, keyPart(name)+".queues", path+"/queues", status, false)
		if status.Status == observed {
			rx, tx := 0, 0
			for _, q := range queues {
				if numbered(q, "rx-") {
					rx++
				}
				if numbered(q, "tx-") {
					tx++
				}
			}
			i.value(m, keyPart(name)+".rx_queues", strconv.Itoa(rx), path+"/queues", "", false)
			i.value(m, keyPart(name)+".tx_queues", strconv.Itoa(tx), path+"/queues", "", false)
		}
	}
}

func parseMemInfo(raw string) map[string]string {
	result := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok {
			result[strings.TrimSpace(key)] = compact(value)
		}
	}
	return result
}

func (i *Inspector) memory() {
	const m = "memory"
	p := i.fs.read(i.ctx, "/proc/meminfo")
	if p.Status == observed {
		values := parseMemInfo(p.Value)
		for _, key := range []string{"MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "HugePages_Total", "HugePages_Free", "HugePages_Rsvd", "HugePages_Surp", "Hugepagesize", "AnonHugePages"} {
			volatile := key == "MemAvailable" || key == "SwapFree" || key == "HugePages_Free" || key == "HugePages_Rsvd" || key == "HugePages_Surp" || key == "AnonHugePages"
			if value, ok := values[key]; ok {
				i.value(m, key, value, "/proc/meminfo", "", volatile)
			} else {
				i.add(m, key, "", absent, "/proc/meminfo", "field not listed", volatile)
			}
		}
	} else {
		i.record(m, "meminfo", "/proc/meminfo", p, false)
	}
	for _, entry := range []struct{ key, path string }{
		{"block_size_bytes", "/sys/devices/system/memory/block_size_bytes"},
		{"thp.enabled", "/sys/kernel/mm/transparent_hugepage/enabled"},
		{"thp.defrag", "/sys/kernel/mm/transparent_hugepage/defrag"},
		{"node.online", "/sys/devices/system/node/online"},
		{"node.possible", "/sys/devices/system/node/possible"},
		{"memory.online_policy", "/sys/devices/system/memory/auto_online_blocks"},
	} {
		i.file(m, entry.key, entry.path, false)
	}
	base := "/sys/devices/system/node"
	names := i.directory(m, "node.entries", base)
	nodes := 0
	for _, name := range names {
		if !numbered(name, "node") {
			continue
		}
		nodes++
		i.file(m, keyPart(name)+".cpulist", base+"/"+name+"/cpulist", false)
		i.file(m, keyPart(name)+".distance", base+"/"+name+"/distance", false)
		// Per-node free memory changes constantly; only topology is kept.
	}
	if names != nil {
		i.value(m, "node.count", strconv.Itoa(nodes), base, "numeric NUMA node directories", false)
	}
}
