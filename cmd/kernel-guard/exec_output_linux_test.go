package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/khizarulhaq/kernel-guard/internal/execwatch"
)

func TestWatchExecTextOutput(t *testing.T) {
	var out bytes.Buffer
	emit, err := watchExecOutput(nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	if err := emit(execwatch.Event{PID: 1234, Comm: "sleep", UID: 1000}); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "exec pid=1234 comm=\"sleep\" uid=1000\n"; got != want {
		t.Errorf("text output = %q, want %q", got, want)
	}
}

func TestWatchExecJSONLines(t *testing.T) {
	var out bytes.Buffer
	emit, err := watchExecOutput([]string{"--json"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	events := []execwatch.Event{
		{PID: 1234, Comm: "sleep", UID: 1000},
		{PID: 5678, Comm: "a\n\"name\"\x1b", UID: 0},
	}
	for _, event := range events {
		if err := emit(event); err != nil {
			t.Fatal(err)
		}
	}

	lines := bytes.Split(out.Bytes(), []byte{'\n'})
	if len(lines) != len(events)+1 || len(lines[len(events)]) != 0 {
		t.Fatalf("expected one newline-terminated record per event, got %q", out.String())
	}
	for i, want := range events {
		var got struct {
			Version int     `json:"schema_version"`
			Event   string  `json:"event"`
			PID     uint32  `json:"pid"`
			Comm    string  `json:"comm"`
			UID     *uint32 `json:"uid"`
		}
		if err := json.Unmarshal(lines[i], &got); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if got.UID == nil {
			t.Fatalf("line %d: missing uid", i+1)
		}
		if *got.UID != want.UID {
			t.Errorf("line %d: uid = %d, want %d", i+1, *got.UID, want.UID)
		}
		if got.Version != 1 || got.Event != "exec" || got.PID != want.PID || got.Comm != want.Comm {
			t.Errorf("line %d: %+v, want version 1 exec with %+v", i+1, got, want)
		}
	}
}

func TestWatchExecRejectsUnsupportedArguments(t *testing.T) {
	for _, args := range [][]string{{"--bad"}, {"--json", "extra"}} {
		var out bytes.Buffer
		if emit, err := watchExecOutput(args, &out); emit != nil || err == nil || out.Len() != 0 {
			t.Errorf("expected %v to be rejected without output", args)
		}
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWatchExecOutputReportsWriteErrors(t *testing.T) {
	want := errors.New("write failed")
	for _, args := range [][]string{nil, {"--json"}} {
		emit, err := watchExecOutput(args, failingWriter{err: want})
		if err != nil {
			t.Fatal(err)
		}
		if err := emit(execwatch.Event{}); !errors.Is(err, want) {
			t.Errorf("write with %v: got %v, want %v", args, err, want)
		}
	}
}
