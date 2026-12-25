// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

func atomicOutput(path string, render func(io.Writer) error) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("output must be an ordinary file (not a symlink or device)")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".virtualization-fingerprint-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if err = render(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeOutput(path string, out io.Writer, render func(io.Writer) error) error {
	if path == "" || path == "-" {
		return render(out)
	}
	return atomicOutput(path, render)
}

func writeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func writeReportCSV(w io.Writer, r Report) error {
	c := csv.NewWriter(w)
	if err := c.Write([]string{"module", "key", "value", "status", "evidence", "detail", "volatile"}); err != nil {
		return err
	}
	for _, f := range r.Findings {
		if err := c.Write([]string{f.Module, f.Key, f.Value, f.Status, f.Evidence, f.Detail, strconv.FormatBool(f.Volatile)}); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func oneLine(s string, maxRunes int) string {
	s = printable(strings.ReplaceAll(s, "\n", " | "))
	runes := []rune(s)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

func tint(value, code string, on bool) string {
	if !on {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}

func terminalColor(out io.Writer, noColor bool) bool {
	_, noColorEnv := os.LookupEnv("NO_COLOR")
	if noColor || noColorEnv || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func renderText(w io.Writer, r Report, color bool) error {
	b := bufio.NewWriter(w)
	fmt.Fprintln(b, tint("VIRTUALIZATION FINGERPRINT "+r.Version, "1;36", color))
	fmt.Fprintln(b, strings.Repeat("─", 72))
	fmt.Fprintf(b, "Host: %s  OS: %s  Kernel: %s\n", oneLine(r.Hostname, 100), oneLine(r.OS, 100), oneLine(r.Kernel, 100))
	fmt.Fprintf(b, "Architecture: %s  Mode: %s  Collection: %s\n", printable(r.Architecture), r.Scope.Mode, r.State)
	fmt.Fprintf(b, "Environment: %s\n", oneLine(r.Classification.Environment, 100))
	if r.Classification.Container != "" {
		fmt.Fprintf(b, "Container: %s\n", oneLine(r.Classification.Container, 100))
	}
	fmt.Fprintf(b, "Hypervisor evidence: %s | heuristic: %d/95\n", tint(oneLine(r.Hypervisor, 100), "1;36", color), r.Confidence)
	fmt.Fprintln(b, oneLine(r.Classification.Reason, 220))
	if r.Classification.LimitedScope {
		fmt.Fprintln(b, "Classification is limited by scope or unavailable evidence.")
	}
	if len(r.Classification.HostCapabilities) > 0 {
		fmt.Fprintln(b, "Host capabilities:", oneLine(strings.Join(r.Classification.HostCapabilities, ", "), 220))
	}
	if r.Fingerprint != "" {
		fmt.Fprintf(b, "Stable evidence SHA-256: %s (%s collection)\n", r.Fingerprint, r.State)
	}
	fmt.Fprintln(b, "Confidence is heuristic, not a probability or attestation.")
	if len(r.Classification.Candidates) > 0 {
		fmt.Fprintln(b, "\nCANDIDATES")
		for _, c := range r.Classification.Candidates {
			fmt.Fprintf(b, "  %-20s weight=%d  families=%s\n", c.Name, c.Score, strings.Join(c.Families, ", "))
		}
	}
	for _, module := range r.Scope.Modules {
		s := r.Collection[module]
		fmt.Fprintf(b, "\n%s  [%s; %d observed, %d absent, %d unavailable, %d skipped]\n",
			tint(strings.ToUpper(module), "1;35", color), s.State, s.Observed, s.Absent, s.Unavailable, s.Skipped)
		for _, f := range r.Findings {
			if f.Module != module {
				continue
			}
			value := oneLine(f.Value, 200)
			if f.Status != observed {
				value = "[" + f.Status + "] " + oneLine(f.Detail, 120)
			}
			if f.Volatile {
				value += " [volatile]"
			}
			fmt.Fprintf(b, "  %-35s %s\n", oneLine(f.Key, 70), value)
		}
	}
	return b.Flush()
}

func renderReport(w io.Writer, r Report, format string, color bool) error {
	switch format {
	case "json":
		return writeJSON(w, r)
	case "csv":
		return writeReportCSV(w, r)
	default:
		return renderText(w, r, color)
	}
}

func renderComparison(w io.Writer, c Comparison, format string) error {
	switch format {
	case "json":
		return writeJSON(w, c)
	case "csv":
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"kind", "module", "key", "before_value", "before_status", "after_value", "after_status", "volatile"}); err != nil {
			return err
		}
		for _, change := range c.Changes {
			x, y := ChangeValue{}, ChangeValue{}
			if change.Before != nil {
				x = *change.Before
			}
			if change.After != nil {
				y = *change.After
			}
			if err := writer.Write([]string{change.Kind, change.Module, change.Key, x.Value, x.Status, y.Value, y.Status, strconv.FormatBool(change.Volatile)}); err != nil {
				return err
			}
		}
		writer.Flush()
		return writer.Error()
	default:
		b := bufio.NewWriter(w)
		fmt.Fprintln(b, "VIRTUALIZATION FINGERPRINT | DRIFT")
		for _, warning := range c.Warnings {
			fmt.Fprintln(b, "Warning:", printable(warning))
		}
		fmt.Fprintf(b, "Added: %d  Removed: %d  Changed: %d\n", c.Added, c.Removed, c.Changed)
		if len(c.Changes) == 0 {
			fmt.Fprintln(b, "No changes detected")
		}
		for _, change := range c.Changes {
			label := oneLine(change.Module+"/"+change.Key, 120)
			before, after := "—", "—"
			if change.Before != nil {
				before = oneLine(change.Before.Value, 180) + " [" + printable(change.Before.Status) + "]"
			}
			if change.After != nil {
				after = oneLine(change.After.Value, 180) + " [" + printable(change.After.Status) + "]"
			}
			fmt.Fprintf(b, "  %-8s %s: %s => %s\n", change.Kind, label, before, after)
		}
		return b.Flush()
	}
}
