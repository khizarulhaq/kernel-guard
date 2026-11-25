package main

import (
	"fmt"
	"os"

	"github.com/khizarulhaq/kernel-guard/internal/kernel"
)

func main() {
	report, err := kernel.Probe()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Kernel release: %s\nArchitecture: %s\n", report.Release, report.Architecture)
	fmt.Printf("Kernel BTF: %s: %s\n", report.BTF.Path, report.BTF.Status())
	fmt.Println("Exec tracepoint metadata:")
	for _, check := range report.ExecTracepoint {
		fmt.Printf("  %s: %s\n", check.Path, check.Status())
	}
}
