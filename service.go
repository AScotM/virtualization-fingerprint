// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"time"
)

const maxServiceOutput = 16 * 1024

type cappedWriter struct {
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

// Drain stdout without retaining unlimited output. A truncated service
// response is never interpreted as an authoritative result.
func (w *cappedWriter) Write(p []byte) (int, error) {
	remaining := w.limit - w.buffer.Len()
	n := len(p)
	if len(p) > remaining {
		w.truncated = true
		p = p[:remaining]
	}
	_, _ = w.buffer.Write(p)
	return n, nil
}

func probeService(parent context.Context, service string) Probe {
	if parent.Err() != nil {
		return probeError(parent.Err())
	}
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return Probe{Status: unavailable, Detail: "systemctl unavailable"}
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--no-pager", "show", "--property=LoadState", "--property=ActiveState", service+".service")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat")
	cmd.WaitDelay = time.Second
	stdout, stderr := cappedWriter{limit: maxServiceOutput}, cappedWriter{limit: maxServiceOutput}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		return Probe{Status: unavailable, Detail: "service probe timed out or canceled"}
	}
	if stdout.truncated || stderr.truncated {
		return Probe{Status: unavailable, Detail: "service output exceeded limit"}
	}
	if err != nil {
		return Probe{Status: unavailable, Detail: "systemctl failed; unit status not confirmed"}
	}
	return parseServiceStatus(stdout.buffer.String())
}
