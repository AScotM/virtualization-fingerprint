// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
)

const maxReportBytes = 64 * 1024 * 1024

type stableRecord struct {
	Module string `json:"module"`
	Key    string `json:"key"`
	Value  string `json:"value"`
	Status string `json:"status"`
}

type stableInventory struct {
	Schema       int            `json:"schema"`
	Scope        Scope          `json:"scope"`
	OS           string         `json:"os"`
	Kernel       string         `json:"kernel"`
	Architecture string         `json:"architecture"`
	Findings     []stableRecord `json:"findings"`
}

func normalizedScope(scope Scope) Scope {
	scope.Modules = append([]string{}, scope.Modules...)
	sort.Strings(scope.Modules)
	return scope
}

// Canonical SHA-256 over stable observations, statuses, scope, OS, kernel
// and architecture. This does not identify a physical machine or attest
// to the authenticity of evidence.
func reportFingerprint(r Report) string {
	inventory := stableInventory{
		Schema: r.Schema, Scope: normalizedScope(r.Scope), OS: r.OS,
		Kernel: r.Kernel, Architecture: r.Architecture, Findings: []stableRecord{},
	}
	for _, f := range r.Findings {
		if !f.Volatile {
			inventory.Findings = append(inventory.Findings, stableRecord{f.Module, f.Key, f.Value, f.Status})
		}
	}
	sort.Slice(inventory.Findings, func(a, b int) bool {
		x, y := inventory.Findings[a], inventory.Findings[b]
		return findingID(x.Module, x.Key) < findingID(y.Module, y.Key)
	})
	b, _ := json.Marshal(inventory)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type ChangeValue struct {
	Value  string `json:"value"`
	Status string `json:"status"`
}

type Change struct {
	Kind     string       `json:"kind"`
	Module   string       `json:"module"`
	Key      string       `json:"key"`
	Before   *ChangeValue `json:"before,omitempty"`
	After    *ChangeValue `json:"after,omitempty"`
	Volatile bool         `json:"volatile,omitempty"`
}

type Comparison struct {
	Schema            int      `json:"schema"`
	Version           string   `json:"version"`
	BeforeFingerprint string   `json:"before_fingerprint,omitempty"`
	AfterFingerprint  string   `json:"after_fingerprint,omitempty"`
	BeforeState       string   `json:"before_state,omitempty"`
	AfterState        string   `json:"after_state,omitempty"`
	IncludeVolatile   bool     `json:"include_volatile"`
	Warnings          []string `json:"warnings"`
	Changes           []Change `json:"changes"`
	Added             int      `json:"added"`
	Removed           int      `json:"removed"`
	Changed           int      `json:"changed"`
}

func schema1Volatile(f Finding) bool {
	if f.Module == "clock" && (f.Key == "uptime" || f.Key == "rtc") {
		return true
	}
	if f.Module == "integration" && !strings.HasPrefix(f.Key, "/") {
		return true
	}
	return f.Volatile
}

func validateReport(r Report) error {
	if r.Schema != 1 && r.Schema != reportSchema {
		return fmt.Errorf("unsupported report schema")
	}
	if r.Findings == nil {
		return fmt.Errorf("report must contain a findings array")
	}
	seen := map[string]bool{}
	if r.Schema == reportSchema {
		if r.Scope.Mode != "live" && r.Scope.Mode != "offline" {
			return fmt.Errorf("invalid report mode")
		}
		if len(r.Scope.Modules) == 0 {
			return fmt.Errorf("report has no module scope")
		}
		valid := map[string]bool{}
		for _, name := range moduleNames {
			valid[name] = true
		}
		modules := map[string]bool{}
		for _, name := range r.Scope.Modules {
			if !valid[name] || modules[name] {
				return fmt.Errorf("invalid or duplicate report module")
			}
			modules[name] = true
		}
		if r.Scope.Mode == "offline" && r.Scope.Services {
			return fmt.Errorf("offline report cannot claim live service probes")
		}
		if r.State != "complete" && r.State != "partial" {
			return fmt.Errorf("invalid collection state")
		}
	}
	for _, f := range r.Findings {
		if f.Module == "" || f.Module == "metadata" || f.Key == "" || strings.ContainsAny(f.Module+f.Key, "\x00\r\n") {
			return fmt.Errorf("invalid finding identity")
		}
		id := findingID(f.Module, f.Key)
		if seen[id] {
			return fmt.Errorf("duplicate finding identity: %s/%s; regenerate report", f.Module, f.Key)
		}
		seen[id] = true
		if r.Schema == reportSchema {
			if !inScope(r.Scope, f.Module) {
				return fmt.Errorf("finding lies outside declared module scope")
			}
			switch f.Status {
			case observed, absent, unavailable, skipped:
			default:
				return fmt.Errorf("invalid finding status")
			}
		}
	}
	if r.Schema == reportSchema {
		if r.Fingerprint != "" {
			if r.FingerprintAlgorithm != fingerprintAlgorithm {
				return fmt.Errorf("unsupported fingerprint algorithm")
			}
			if reportFingerprint(r) != r.Fingerprint {
				return fmt.Errorf("report fingerprint mismatch")
			}
		} else if r.State == "complete" {
			return fmt.Errorf("complete report is missing its stable fingerprint")
		}
	}
	return nil
}

func loadReport(path string) (Report, error) {
	var r Report
	info, err := os.Stat(path)
	if err != nil {
		return r, fmt.Errorf("cannot access report file")
	}
	if !info.Mode().IsRegular() {
		return r, fmt.Errorf("report input must be a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, fmt.Errorf("cannot open report file")
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return r, fmt.Errorf("report input must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil || len(data) > maxReportBytes {
		return r, fmt.Errorf("cannot read report or report exceeds 64 MiB")
	}
	if err = json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("invalid report JSON: %w", err)
	}
	return r, validateReport(r)
}

func inferLegacyModules(r Report) []string {
	set := map[string]bool{}
	for _, f := range r.Findings {
		set[f.Module] = true
	}
	return sortedSet(set)
}

func comparableRecords(r Report, includeVolatile bool) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range r.Findings {
		if r.Schema == 1 {
			f.Volatile = schema1Volatile(f)
		}
		out[findingID(f.Module, f.Key)] = f
	}
	for _, m := range []struct {
		key, value string
		volatile   bool
	}{
		{"os", r.OS, false}, {"kernel", r.Kernel, false}, {"architecture", r.Architecture, false}, {"hostname", r.Hostname, true},
	} {
		if m.volatile && !includeVolatile {
			continue
		}
		out[findingID("metadata", m.key)] = Finding{Module: "metadata", Key: m.key, Value: m.value, Status: observed, Volatile: m.volatile}
	}
	return out
}

func compareReports(a, b Report, includeVolatile bool) (Comparison, error) {
	c := Comparison{
		Schema: reportSchema, Version: version, BeforeFingerprint: a.Fingerprint, AfterFingerprint: b.Fingerprint,
		BeforeState: a.State, AfterState: b.State, IncludeVolatile: includeVolatile, Warnings: []string{}, Changes: []Change{},
	}
	if err := validateReport(a); err != nil {
		return c, fmt.Errorf("before report: %w", err)
	}
	if err := validateReport(b); err != nil {
		return c, fmt.Errorf("after report: %w", err)
	}
	if a.Schema != b.Schema {
		return c, fmt.Errorf("schema mismatch; collect both snapshots with the same version")
	}
	if a.Schema == 1 {
		if !reflect.DeepEqual(inferLegacyModules(a), inferLegacyModules(b)) {
			return c, fmt.Errorf("legacy module scopes differ")
		}
		c.Warnings = append(c.Warnings, "legacy reports have no verified scope or fingerprint; combined fields can include volatile data")
	} else {
		if !reflect.DeepEqual(normalizedScope(a.Scope), normalizedScope(b.Scope)) {
			return c, fmt.Errorf("report scopes differ (mode, modules, redaction or service settings)")
		}
		if a.State != "complete" || b.State != "complete" {
			c.Warnings = append(c.Warnings, "one or both reports have incomplete evidence; changes may reflect collection availability")
		}
	}
	left, right := comparableRecords(a, includeVolatile), comparableRecords(b, includeVolatile)
	keys := map[string]bool{}
	for key := range left {
		keys[key] = true
	}
	for key := range right {
		keys[key] = true
	}
	for _, id := range sortedSet(keys) {
		x, existsX := left[id]
		y, existsY := right[id]
		if !includeVolatile && (x.Volatile || y.Volatile) {
			continue
		}
		change := Change{Module: x.Module, Key: x.Key, Volatile: x.Volatile || y.Volatile}
		if !existsX {
			change.Module, change.Key = y.Module, y.Key
		}
		if existsX {
			change.Before = &ChangeValue{x.Value, x.Status}
		}
		if existsY {
			change.After = &ChangeValue{y.Value, y.Status}
		}
		switch {
		case !existsX:
			change.Kind = "added"
			c.Added++
		case !existsY:
			change.Kind = "removed"
			c.Removed++
		case x.Value != y.Value || x.Status != y.Status:
			change.Kind = "changed"
			c.Changed++
		default:
			continue
		}
		c.Changes = append(c.Changes, change)
	}
	return c, nil
}

func sameTarget(a, b string) bool {
	if a == "" || b == "" || a == "-" || b == "-" {
		return false
	}
	x, xe := os.Stat(a)
	y, ye := os.Stat(b)
	if xe == nil && ye == nil && os.SameFile(x, y) {
		return true
	}
	resolve := func(path string) string {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return path
		}
		if v, err := filepath.EvalSymlinks(absolute); err == nil {
			return v
		}
		if v, err := filepath.EvalSymlinks(filepath.Dir(absolute)); err == nil {
			return filepath.Join(v, filepath.Base(absolute))
		}
		return absolute
	}
	return resolve(a) == resolve(b)
}
