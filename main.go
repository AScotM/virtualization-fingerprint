// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

func parseOptions(args []string, out, errOut io.Writer) (Options, bool, error) {
	o := Options{Command: "inspect"}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		o.Command, args = args[0], args[1:]
	}
	if o.Command == "version" && len(args) == 0 {
		fmt.Fprintln(out, "virtualization-fingerprint "+version)
		return o, true, nil
	}
	flags := flag.NewFlagSet(o.Command, flag.ContinueOnError)
	flags.SetOutput(errOut)
	flags.StringVar(&o.Root, "root", "/", "filesystem root (offline unless /)")
	flags.StringVar(&o.Format, "format", "text", "text, json, or csv")
	flags.StringVar(&o.Output, "output", "-", "private atomic output file, or - for stdout")
	flags.BoolVar(&o.NoColor, "no-color", false, "disable color (also honors NO_COLOR and redirection)")
	flags.BoolVar(&o.Redact, "redact", false, "omit hostname and MAC addresses")
	flags.BoolVar(&o.NoServices, "no-services", false, "skip systemctl service queries")
	flags.DurationVar(&o.Timeout, "timeout", 20*time.Second, "collection deadline (regular kernel I/O may not be interruptible)")
	flags.BoolVar(&o.Strict, "strict", false, "exit 1 for partial requested collection")
	flags.StringVar(&o.Before, "before", "", "older JSON report (compare)")
	flags.StringVar(&o.After, "after", "", "newer JSON report (compare)")
	flags.BoolVar(&o.IncludeVolatile, "include-volatile", false, "include runtime/volatile findings in comparison")
	flags.BoolVar(&o.FailOnChange, "fail-on-change", false, "exit 1 when drift is detected (compare)")
	help, showVersion := false, false
	flags.BoolVar(&help, "help", false, "show help")
	flags.BoolVar(&showVersion, "version", false, "print version")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Virtualization Fingerprint %s — read-only Linux diagnostics\n", version)
		fmt.Fprintln(flags.Output(), "Usage: virtualization-fingerprint [inspect|report|compare|"+strings.Join(moduleNames, "|")+"] [flags]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return o, true, nil
		}
		return o, false, err
	}
	if help || o.Command == "help" {
		flags.SetOutput(out)
		flags.Usage()
		return o, true, nil
	}
	if showVersion {
		fmt.Fprintln(out, "virtualization-fingerprint "+version)
		return o, true, nil
	}
	if flags.NArg() != 0 {
		return o, false, fmt.Errorf("unexpected positional argument")
	}
	o.Format = strings.ToLower(o.Format)
	if o.Format != "text" && o.Format != "json" && o.Format != "csv" {
		return o, false, fmt.Errorf("format must be text, json or csv")
	}
	if o.Timeout <= 0 {
		return o, false, fmt.Errorf("timeout must be positive")
	}
	if o.Command == "compare" {
		if o.Before == "" || o.After == "" {
			return o, false, fmt.Errorf("compare requires -before and -after")
		}
		if sameTarget(o.Output, o.Before) || sameTarget(o.Output, o.After) {
			return o, false, fmt.Errorf("comparison output must not overwrite an input report")
		}
		if o.Root != "/" || o.Redact || o.NoServices || o.Strict {
			return o, false, fmt.Errorf("collection flags are not applicable to compare")
		}
	} else {
		valid := o.Command == "inspect" || o.Command == "report"
		for _, name := range moduleNames {
			if name == o.Command {
				valid = true
			}
		}
		if !valid {
			return o, false, fmt.Errorf("unknown command %q", o.Command)
		}
		if o.Before != "" || o.After != "" || o.IncludeVolatile || o.FailOnChange {
			return o, false, fmt.Errorf("comparison flags require compare")
		}
	}
	return o, false, nil
}

func (i *Inspector) collect() Report {
	i.metadata()
	collectors := map[string]func(){
		"identity": i.identity, "environment": i.environment, "cpu": i.cpu,
		"virtio": i.virtio, "clock": i.clock, "storage": i.storage,
		"network": i.network, "memory": i.memory, "security": i.security, "integration": i.integration,
	}
	for _, name := range i.report.Scope.Modules {
		if i.internalError != nil {
			break
		}
		if i.ctx.Err() != nil {
			i.add(name, "collection", "", unavailable, "collection", "deadline exceeded or canceled", false)
			continue
		}
		collectors[name]()
	}
	i.finish()
	return i.report
}

func run(parent context.Context, args []string, out, errOut io.Writer, now func() time.Time) int {
	o, done, err := parseOptions(args, out, errOut)
	if err != nil {
		fmt.Fprintln(errOut, "virtualization-fingerprint:", printable(err.Error()))
		return 2
	}
	if done {
		return 0
	}
	if o.Command == "compare" {
		before, err := loadReport(o.Before)
		if err != nil {
			fmt.Fprintln(errOut, "before report:", printable(err.Error()))
			return 2
		}
		after, err := loadReport(o.After)
		if err != nil {
			fmt.Fprintln(errOut, "after report:", printable(err.Error()))
			return 2
		}
		diff, err := compareReports(before, after, o.IncludeVolatile)
		if err != nil {
			fmt.Fprintln(errOut, "comparison:", printable(err.Error()))
			return 2
		}
		if err = writeOutput(o.Output, out, func(w io.Writer) error { return renderComparison(w, diff, o.Format) }); err != nil {
			fmt.Fprintln(errOut, "comparison output:", printable(err.Error()))
			return 2
		}
		if o.FailOnChange && len(diff.Changes) > 0 {
			return 1
		}
		return 0
	}
	filesystem, err := openProbeFS(o.Root)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	defer filesystem.Close()
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	i := newInspector(ctx, filesystem, o, now())
	r := i.collect()
	if err := writeOutput(o.Output, out, func(w io.Writer) error {
		return renderReport(w, r, o.Format, o.Output == "-" && terminalColor(w, o.NoColor))
	}); err != nil {
		fmt.Fprintln(errOut, "report output:", printable(err.Error()))
		return 2
	}
	if i.internalError != nil {
		fmt.Fprintln(errOut, printable(i.internalError.Error()))
		return 2
	}
	if ctx.Err() != nil {
		fmt.Fprintln(errOut, "collection canceled or timed out; report may be partial")
		return 2
	}
	if o.Strict && r.State != "complete" {
		return 1
	}
	return 0
}
