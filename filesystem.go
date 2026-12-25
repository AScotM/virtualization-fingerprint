// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const maxProbeBytes = 64 * 1024
const maxCPUInfoBytes = 4 * 1024 * 1024
const maxDirEntries = 8192

type Probe struct {
	Value  string
	Status string
	Detail string
}

// os.Root confines path traversal, including relative symlinks, to the
// selected descriptor. Absolute symlinks are deliberately not followed in
// an offline tree. Only regular pseudo-files are read, never device nodes.
type ProbeFS struct {
	root *os.Root
	live bool
}

func openProbeFS(path string) (*ProbeFS, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve inspection root")
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return nil, fmt.Errorf("cannot open inspection root: %s", probeError(err).Detail)
	}
	return &ProbeFS{root: root, live: absolute == "/"}, nil
}

func (p *ProbeFS) Close() error { return p.root.Close() }

func rootedPath(path string) (string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("expected absolute evidence path")
	}
	name := strings.TrimPrefix(path, "/")
	if name == "" || !fs.ValidPath(name) || name == "." {
		return "", fmt.Errorf("invalid evidence path")
	}
	return name, nil
}

func probeError(err error) Probe {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return Probe{Status: unavailable, Detail: "collection canceled or timed out"}
	case errors.Is(err, fs.ErrNotExist):
		return Probe{Status: absent, Detail: "path not found in inspection root"}
	case errors.Is(err, fs.ErrPermission):
		return Probe{Status: unavailable, Detail: "permission denied"}
	default:
		// Avoid printing host paths in offline reports. Errors from os.Root
		// may include rejected symlink targets and local paths.
		return Probe{Status: unavailable, Detail: "probe failed, refused or path escaped inspection root"}
	}
}

func (p *ProbeFS) read(ctx context.Context, path string) Probe {
	if err := ctx.Err(); err != nil {
		return probeError(err)
	}
	name, err := rootedPath(path)
	if err != nil {
		return probeError(err)
	}
	info, err := p.root.Stat(name)
	if err != nil {
		return probeError(err)
	}
	if !info.Mode().IsRegular() {
		return Probe{Status: unavailable, Detail: "non-regular file refused"}
	}
	// A second check after opening handles replacement races. Nonblocking
	// mode also prevents a substituted named pipe from hanging open().
	f, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return probeError(err)
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return probeError(err)
	}
	if !info.Mode().IsRegular() {
		return Probe{Status: unavailable, Detail: "non-regular file refused"}
	}
	limit := maxProbeBytes
	if path == "/proc/cpuinfo" {
		limit = maxCPUInfoBytes
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return probeError(err)
	}
	if len(b) > limit {
		return Probe{Status: unavailable, Detail: "file exceeds read limit"}
	}
	if err := ctx.Err(); err != nil {
		return probeError(err)
	}
	return Probe{Value: strings.TrimSpace(strings.ToValidUTF8(string(b), "�")), Status: observed}
}

func (p *ProbeFS) presence(ctx context.Context, path string) Probe {
	if err := ctx.Err(); err != nil {
		return probeError(err)
	}
	name, err := rootedPath(path)
	if err != nil {
		return probeError(err)
	}
	info, err := p.root.Stat(name)
	if err != nil {
		return probeError(err)
	}
	kind := "present"
	switch {
	case info.Mode()&os.ModeDevice != 0:
		if info.Mode()&os.ModeCharDevice != 0 {
			kind = "character device present"
		} else {
			kind = "block device present"
		}
	case info.IsDir():
		kind = "directory present"
	case info.Mode()&os.ModeNamedPipe != 0:
		kind = "named pipe present"
	case info.Mode()&os.ModeSocket != 0:
		kind = "socket present"
	}
	return Probe{Status: observed, Value: kind, Detail: "metadata only; never opened"}
}

func (p *ProbeFS) directory(ctx context.Context, path string) ([]string, Probe) {
	if err := ctx.Err(); err != nil {
		return nil, probeError(err)
	}
	name, err := rootedPath(path)
	if err != nil {
		return nil, probeError(err)
	}
	info, err := p.root.Stat(name)
	if err != nil {
		return nil, probeError(err)
	}
	if !info.IsDir() {
		return nil, Probe{Status: unavailable, Detail: "not a directory"}
	}
	f, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, probeError(err)
	}
	defer f.Close()
	entries, err := f.ReadDir(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, probeError(err)
	}
	if len(entries) > maxDirEntries {
		return nil, Probe{Status: unavailable, Detail: "directory exceeds entry limit"}
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, Probe{Status: observed, Value: fmt.Sprint(len(names)), Detail: "directory entries"}
}

func (p *ProbeFS) link(ctx context.Context, path string) Probe {
	if err := ctx.Err(); err != nil {
		return probeError(err)
	}
	name, err := rootedPath(path)
	if err != nil {
		return probeError(err)
	}
	target, err := p.root.Readlink(name)
	if err != nil {
		return probeError(err)
	}
	// Inspect only the driver link's name: do not open its target.
	return Probe{Status: observed, Value: filepath.Base(target), Detail: "symlink basename only"}
}
