// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

const version = "2.0.0"
const reportSchema = 2
const fingerprintAlgorithm = "sha256/stable-evidence-v2"
const maxFindings = 50000
const maxEvidenceBytes = 8 * 1024 * 1024

const (
	observed    = "observed"
	absent      = "absent"
	unavailable = "unavailable"
	skipped     = "skipped"
)

var moduleNames = []string{
	"identity", "environment", "cpu", "virtio", "clock", "storage",
	"network", "memory", "security", "integration",
}

// Finding represents one uniquely keyed item of guest-visible evidence.
// Absence of a pathname is not a statement that the hardware is absent.
type Finding struct {
	Module   string `json:"module"`
	Key      string `json:"key"`
	Value    string `json:"value"`
	Status   string `json:"status"`
	Evidence string `json:"evidence,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Volatile bool   `json:"volatile,omitempty"`
}

type Scope struct {
	Mode     string   `json:"mode"`
	Modules  []string `json:"modules"`
	Redacted bool     `json:"redacted"`
	Services bool     `json:"service_probes"`
}

type ModuleStatus struct {
	State       string `json:"state"`
	Observed    int    `json:"observed"`
	Absent      int    `json:"absent"`
	Unavailable int    `json:"unavailable"`
	Skipped     int    `json:"skipped"`
}

type Signal struct {
	Candidate string `json:"candidate"`
	Family    string `json:"family"`
	Weight    int    `json:"weight"`
	Evidence  string `json:"evidence"`
}

type Candidate struct {
	Name     string   `json:"name"`
	Score    int      `json:"score"`
	Families []string `json:"families"`
}

type Classification struct {
	Environment       string      `json:"environment"`
	Container         string      `json:"container,omitempty"`
	ContainerEvidence []string    `json:"container_evidence,omitempty"`
	Hypervisor        string      `json:"hypervisor"`
	Confidence        int         `json:"confidence"`
	Reason            string      `json:"reason"`
	Candidates        []Candidate `json:"candidates"`
	Signals           []Signal    `json:"signals"`
	GenericSignals    []string    `json:"generic_signals"`
	HostCapabilities  []string    `json:"host_capabilities"`
	LimitedScope      bool        `json:"limited_scope"`
}

type Report struct {
	Schema               int                     `json:"schema"`
	Version              string                  `json:"version,omitempty"`
	Generated            string                  `json:"generated"`
	Hostname             string                  `json:"hostname"`
	OS                   string                  `json:"os"`
	Kernel               string                  `json:"kernel"`
	Architecture         string                  `json:"architecture"`
	Hypervisor           string                  `json:"hypervisor"`
	Confidence           int                     `json:"confidence"`
	Scope                Scope                   `json:"scope"`
	Classification       Classification          `json:"classification"`
	Collection           map[string]ModuleStatus `json:"collection"`
	State                string                  `json:"state"`
	Findings             []Finding               `json:"findings"`
	Fingerprint          string                  `json:"fingerprint,omitempty"`
	FingerprintAlgorithm string                  `json:"fingerprint_algorithm,omitempty"`
}

type Options struct {
	Command, Root, Format, Output       string
	Before, After                       string
	NoColor, Redact, NoServices, Strict bool
	IncludeVolatile, FailOnChange       bool
	Timeout                             time.Duration
}

type Inspector struct {
	ctx           context.Context
	fs            *ProbeFS
	opts          Options
	report        Report
	keys          map[string]bool
	signals       map[string]Signal
	generic       map[string]bool
	container     map[string]bool
	containerType map[string]bool
	capabilities  map[string]bool
	internalError error
	evidenceBytes int
}

func newInspector(ctx context.Context, filesystem *ProbeFS, opts Options, now time.Time) *Inspector {
	modules := []string{opts.Command}
	if opts.Command == "inspect" || opts.Command == "report" {
		modules = append([]string{}, moduleNames...)
	}
	serviceScope := false
	for _, module := range modules {
		if module == "integration" {
			serviceScope = true
		}
	}
	mode := "offline"
	if filesystem.live {
		mode = "live"
	}
	return &Inspector{
		ctx: ctx, fs: filesystem, opts: opts,
		keys: map[string]bool{}, signals: map[string]Signal{}, generic: map[string]bool{},
		container: map[string]bool{}, containerType: map[string]bool{}, capabilities: map[string]bool{},
		report: Report{
			Schema: reportSchema, Version: version, Generated: now.UTC().Format(time.RFC3339),
			Scope:    Scope{Mode: mode, Modules: modules, Redacted: opts.Redact, Services: serviceScope && !opts.NoServices && filesystem.live},
			Findings: []Finding{}, Collection: map[string]ModuleStatus{},
		},
	}
}

// Use a NUL delimiter rather than a slash: actual keys may include punctuation.
func findingID(module, key string) string { return module + "\x00" + key }

func keyPart(name string) string {
	var result strings.Builder
	for _, b := range []byte(name) {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' {
			result.WriteByte(b)
		} else {
			fmt.Fprintf(&result, "%%%02X", b)
		}
	}
	return result.String()
}

func (i *Inspector) add(module, key, value, status, evidence, detail string, volatile bool) {
	if i.internalError != nil {
		return
	}
	cost := len(module) + len(key) + len(value) + len(status) + len(evidence) + len(detail)
	if len(i.report.Findings) >= maxFindings || cost > maxEvidenceBytes-i.evidenceBytes {
		i.internalError = fmt.Errorf("report evidence limit exceeded; collection is partial")
		return
	}
	i.evidenceBytes += cost
	id := findingID(module, key)
	if i.keys[id] {
		i.internalError = fmt.Errorf("duplicate finding identity: %s/%s", module, key)
		return
	}
	i.keys[id] = true
	i.report.Findings = append(i.report.Findings, Finding{
		Module: module, Key: key, Value: value, Status: status, Evidence: evidence, Detail: detail, Volatile: volatile,
	})
}

func (i *Inspector) value(module, key, value, evidence, detail string, volatile bool) {
	i.add(module, key, value, observed, evidence, detail, volatile)
}

func (i *Inspector) record(module, key, path string, p Probe, volatile bool) string {
	value := p.Value
	if p.Status != observed {
		value = ""
	}
	i.add(module, key, value, p.Status, path, p.Detail, volatile)
	return value
}

func (i *Inspector) file(module, key, path string, volatile bool) string {
	return i.record(module, key, path, i.fs.read(i.ctx, path), volatile)
}

func (i *Inspector) exists(module, key, path string) bool {
	p := i.fs.presence(i.ctx, path)
	i.record(module, key, path, p, false)
	return p.Status == observed
}

func (i *Inspector) directory(module, key, path string) []string {
	names, p := i.fs.directory(i.ctx, path)
	i.record(module, key, path, p, false)
	return names
}

func (i *Inspector) driver(module, key, path string) string {
	return i.record(module, key, path, i.fs.link(i.ctx, path), false)
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func inScope(scope Scope, name string) bool {
	for _, m := range scope.Modules {
		if m == name {
			return true
		}
	}
	return false
}

// Collection status describes coverage, not whether a certain feature exists.
func (i *Inspector) finish() {
	for _, module := range i.report.Scope.Modules {
		s := ModuleStatus{}
		for _, f := range i.report.Findings {
			if f.Module != module {
				continue
			}
			switch f.Status {
			case observed:
				s.Observed++
			case absent:
				s.Absent++
			case unavailable:
				s.Unavailable++
			case skipped:
				s.Skipped++
			}
		}
		switch {
		case s.Observed == 0 && s.Absent == 0 && s.Unavailable == 0 && s.Skipped > 0:
			s.State = "skipped"
		case s.Observed == 0:
			s.State = "unavailable"
		case s.Unavailable > 0:
			s.State = "partial"
		default:
			s.State = "complete"
		}
		i.report.Collection[module] = s
	}
	i.report.State = "complete"
	for _, s := range i.report.Collection {
		if s.State == "unavailable" || s.State == "partial" {
			i.report.State = "partial"
			break
		}
	}
	if i.ctx.Err() != nil || i.internalError != nil {
		i.report.State = "partial"
	}
	i.report.Classification = i.classify()
	i.report.Hypervisor = i.report.Classification.Hypervisor
	i.report.Confidence = i.report.Classification.Confidence
	// Preserve the familiar module order; sort keys within each module.
	order := map[string]int{}
	for idx, name := range moduleNames {
		order[name] = idx
	}
	sort.Slice(i.report.Findings, func(a, b int) bool {
		x, y := i.report.Findings[a], i.report.Findings[b]
		if x.Module != y.Module {
			return order[x.Module] < order[y.Module]
		}
		return x.Key < y.Key
	})
	// Fingerprints describe visible stable evidence, including statuses. A
	// partial collection remains explicitly partial; never hash a canceled
	// collection or one with no observed stable evidence.
	stableObserved := false
	for _, f := range i.report.Findings {
		if f.Status == observed && !f.Volatile {
			stableObserved = true
			break
		}
	}
	if i.ctx.Err() == nil && i.internalError == nil && (stableObserved || i.report.State == "complete") {
		i.report.FingerprintAlgorithm = fingerprintAlgorithm
		i.report.Fingerprint = reportFingerprint(i.report)
	}
}

func compact(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
