// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"sort"
	"strings"
)

// A candidate receives only the strongest signal within a source family.
// Repeated device names, loaded modules and correlated firmware strings
// cannot inflate confidence by sheer quantity.
func (i *Inspector) signal(candidate, family string, weight int, evidence string) {
	key := candidate + "\x00" + family
	old, ok := i.signals[key]
	if !ok || weight > old.Weight || (weight == old.Weight && evidence < old.Evidence) {
		i.signals[key] = Signal{candidate, family, weight, evidence}
	}
}

func (i *Inspector) genericSignal(value string) { i.generic[value] = true }
func (i *Inspector) capability(value string)    { i.capabilities[value] = true }

// Family names are intentionally narrow and based on recognizable evidence.
// A firmware vendor such as Microsoft alone is not enough.
func vendorFromText(value string) string {
	s := strings.ToLower(value)
	switch {
	case strings.Contains(s, "virtualbox"), strings.Contains(s, "innotek"):
		return "VirtualBox"
	case strings.Contains(s, "vmware"):
		return "VMware"
	case strings.Contains(s, "hyper-v"), strings.Contains(s, "hyperv"), strings.Contains(s, "microsoft hv"):
		return "Hyper-V"
	case strings.Contains(s, "xen"):
		return "Xen"
	case strings.Contains(s, "qemu"), strings.Contains(s, "kvm"):
		return "KVM/QEMU"
	case strings.Contains(s, "bhyve"):
		return "bhyve"
	case strings.Contains(s, "parallels"):
		return "Parallels"
	case strings.Contains(s, "bochs"):
		return "Bochs-compatible"
	}
	return ""
}

func (i *Inspector) observeDriver(name, path string) {
	switch name {
	case "vmxnet3", "vmw_pvscsi", "vmwgfx":
		i.signal("VMware", "device-driver", 30, path)
	case "hv_netvsc", "hv_storvsc", "hv_vmbus":
		i.signal("Hyper-V", "device-driver", 30, path)
	case "xen_netfront", "xen_blkfront", "xen-blkfront":
		i.signal("Xen", "device-driver", 30, path)
	case "vboxguest", "vboxvideo":
		i.signal("VirtualBox", "device-driver", 30, path)
	default:
		if strings.HasPrefix(name, "virtio") {
			i.genericSignal("virtio device driver observed")
		}
	}
}

func (i *Inspector) classify() Classification {
	c := Classification{
		Environment: "undetermined", Hypervisor: "undetermined",
		Candidates: []Candidate{}, Signals: []Signal{}, GenericSignals: sortedSet(i.generic),
		HostCapabilities: sortedSet(i.capabilities), ContainerEvidence: sortedSet(i.container),
		LimitedScope: len(i.report.Scope.Modules) != len(moduleNames) || i.report.State != "complete",
	}
	if len(i.containerType) > 0 {
		types := sortedSet(i.containerType)
		c.Container = strings.Join(types, ", ")
		c.Environment = "container evidence"
	} else if len(i.container) > 0 {
		c.Container = "unknown container type"
		c.Environment = "container evidence"
	}
	type accumulator struct {
		score    int
		families map[string]bool
	}
	candidates := map[string]*accumulator{}
	for _, signal := range i.signals {
		c.Signals = append(c.Signals, signal)
		a := candidates[signal.Candidate]
		if a == nil {
			a = &accumulator{families: map[string]bool{}}
			candidates[signal.Candidate] = a
		}
		a.score += signal.Weight
		a.families[signal.Family] = true
	}
	sort.Slice(c.Signals, func(a, b int) bool {
		x, y := c.Signals[a], c.Signals[b]
		if x.Candidate != y.Candidate {
			return x.Candidate < y.Candidate
		}
		return x.Family < y.Family
	})
	for name, a := range candidates {
		c.Candidates = append(c.Candidates, Candidate{name, a.score, sortedSet(a.families)})
	}
	sort.Slice(c.Candidates, func(a, b int) bool {
		x, y := c.Candidates[a], c.Candidates[b]
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		return x.Name < y.Name
	})
	switch {
	case len(c.Candidates) == 0 && i.generic["CPU hypervisor flag observed"]:
		c.Hypervisor = "unknown hypervisor"
		c.Confidence = 25
		c.Reason = "CPU advertises a hypervisor, but no vendor-specific signal was collected"
		if c.Environment == "undetermined" {
			c.Environment = "guest evidence"
		}
	case len(c.Candidates) == 0 && len(i.generic) > 0:
		c.Reason = "guest-compatible interfaces observed; no vendor-specific virtualization signal"
	case len(c.Candidates) == 0:
		c.Reason = "insufficient guest evidence; bare metal is not established"
	case len(c.Candidates) > 1 && c.Candidates[0].Score-c.Candidates[1].Score < 15:
		c.Reason = "conflicting vendor evidence; no unambiguous winner"
		if c.Environment == "undetermined" {
			c.Environment = "conflicting guest evidence"
		}
	default:
		top := c.Candidates[0]
		c.Hypervisor = top.Name
		c.Confidence = min(top.Score, 95)
		if len(top.Families) == 1 {
			c.Confidence = min(c.Confidence, 60)
		}
		if len(c.Candidates) > 1 {
			c.Confidence = max(5, c.Confidence-10)
		}
		c.Reason = "vendor indicators grouped by independent evidence family"
		if c.Environment == "undetermined" {
			c.Environment = "guest evidence"
		}
	}
	// The collection can see outer-host DMI and CPU data from a container.
	// Keep container and hypervisor evidence separate, never claim nesting.
	if c.Environment == "container evidence" {
		c.Reason += "; hypervisor signals may describe the enclosing system"
	}
	return c
}
