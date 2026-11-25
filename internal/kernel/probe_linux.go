package kernel

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// Report describes what is visible to the current process, not whether it can load eBPF.
type Report struct {
	Release        string
	Architecture   string
	BTF            FileCheck
	ExecTracepoint []FileCheck
}

// FileCheck records the result of opening and reading one byte from a kernel file.
type FileCheck struct {
	Path string
	err  error
}

// Status summarizes the result as a human-readable diagnostic.
func (c FileCheck) Status() string {
	switch {
	case c.err == nil:
		return "readable"
	case errors.Is(c.err, fs.ErrNotExist):
		return "not found"
	case errors.Is(c.err, fs.ErrPermission):
		return "permission denied"
	default:
		return fmt.Sprintf("unreadable (%v)", c.err)
	}
}

// Probe reads kernel identity and checks the standard Linux BTF and tracepoint paths.
func Probe() (Report, error) {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return Report{}, fmt.Errorf("uname: %w", err)
	}

	return Report{
		Release:      utsString(uts.Release[:]),
		Architecture: utsString(uts.Machine[:]),
		BTF:          checkFile("/sys/kernel/btf/vmlinux"),
		ExecTracepoint: checkFirstReadable(
			"/sys/kernel/tracing/events/sched/sched_process_exec/id",
			"/sys/kernel/debug/tracing/events/sched/sched_process_exec/id",
		),
	}, nil
}

// Linux char arrays in Utsname can be signed or unsigned depending on the architecture.
func utsString[T ~int8 | ~uint8](chars []T) string {
	bytes := make([]byte, 0, len(chars))
	for _, char := range chars {
		if char == 0 {
			break
		}
		bytes = append(bytes, byte(char))
	}
	return string(bytes)
}

func checkFirstReadable(paths ...string) []FileCheck {
	checks := make([]FileCheck, 0, len(paths))
	for _, path := range paths {
		check := checkFile(path)
		checks = append(checks, check)
		if check.err == nil {
			break
		}
	}
	return checks
}

func checkFile(path string) FileCheck {
	file, err := os.Open(path)
	if err != nil {
		return FileCheck{Path: path, err: err}
	}
	defer file.Close()

	// A read tests accessibility without pulling the whole BTF blob into memory.
	var firstByte [1]byte
	_, err = io.ReadFull(file, firstByte[:])
	return FileCheck{Path: path, err: err}
}
