package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/khizarulhaq/kernel-guard/internal/execwatch"
)

type execJSONRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Event         string `json:"event"`
	PID           uint32 `json:"pid"`
	Comm          string `json:"comm"`
	UID           uint32 `json:"uid"`
}

// watchExecOutput selects an output format without starting the kernel watcher.
func watchExecOutput(args []string, out io.Writer) (func(execwatch.Event) error, error) {
	switch {
	case len(args) == 0:
		return func(event execwatch.Event) error {
			_, err := fmt.Fprintf(out, "exec pid=%d comm=%q uid=%d\n", event.PID, event.Comm, event.UID)
			return err
		}, nil
	case len(args) == 1 && args[0] == "--json":
		encoder := json.NewEncoder(out)
		return func(event execwatch.Event) error {
			return encoder.Encode(execJSONRecord{
				SchemaVersion: 1,
				Event:         "exec",
				PID:           event.PID,
				Comm:          event.Comm,
				UID:           event.UID,
			})
		}, nil
	default:
		return nil, errors.New(usage)
	}
}
