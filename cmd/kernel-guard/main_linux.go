package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/khizarulhaq/kernel-guard/internal/execwatch"
	"github.com/khizarulhaq/kernel-guard/internal/kernel"
)

const usage = "Usage: kernel-guard [watch-exec]"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return runProbe()
	}
	if len(args) == 1 {
		switch args[0] {
		case "watch-exec":
			return runWatchExec()
		case "-h", "--help":
			fmt.Println(usage)
			return nil
		}
	}
	return errors.New(usage)
}

func runProbe() error {
	report, err := kernel.Probe()
	if err != nil {
		return err
	}

	fmt.Printf("Kernel release: %s\nArchitecture: %s\n", report.Release, report.Architecture)
	fmt.Printf("Kernel BTF: %s: %s\n", report.BTF.Path, report.BTF.Status())
	fmt.Println("Exec tracepoint metadata:")
	for _, check := range report.ExecTracepoint {
		fmt.Printf("  %s: %s\n", check.Path, check.Status())
	}
	return nil
}

func runWatchExec() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return execwatch.Watch(ctx, func(event execwatch.Event) error {
		_, err := fmt.Printf("exec pid=%d comm=%q\n", event.PID, event.Comm)
		return err
	})
}
