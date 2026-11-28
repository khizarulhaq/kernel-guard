package execwatch

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf"
)

func TestDecodeEvent(t *testing.T) {
	for _, tc := range []struct {
		name string
		comm string
		want string
		uid  uint32
	}{
		{"zero-padded name", "sleep\x00", "sleep", 1000},
		{"bytes after terminator", "sh\x00ignore", "sh", 0},
		{"no terminator", "1234567890123456", "1234567890123456", 0x01020304},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw [24]byte
			binary.NativeEndian.PutUint32(raw[:4], 4321)
			copy(raw[4:20], tc.comm)
			binary.NativeEndian.PutUint32(raw[20:], tc.uid)

			got, err := decodeEvent(raw[:])
			if err != nil {
				t.Fatal(err)
			}
			if want := (Event{PID: 4321, Comm: tc.want, UID: tc.uid}); got != want {
				t.Errorf("decodeEvent() = %+v; want %+v", got, want)
			}
		})
	}
}

func TestDecodeEventRejectsWrongLength(t *testing.T) {
	for _, size := range []int{0, 20, 23, 25} {
		if _, err := decodeEvent(make([]byte, size)); err == nil {
			t.Errorf("decodeEvent accepted a %d-byte record", size)
		}
	}
}

func TestExecProgramEncodes(t *testing.T) {
	spec := newCollectionSpec()
	if queue := spec.Maps[eventMapName]; queue == nil || queue.Type != ebpf.RingBuf {
		t.Fatalf("expected an event ring buffer, got %+v", queue)
	}
	prog := spec.Programs[programName]
	if prog == nil || prog.Type != ebpf.TracePoint {
		t.Fatalf("expected a tracepoint program, got %+v", prog)
	}
	mapLoads := 0
	for _, ins := range prog.Instructions {
		if ins.IsLoadFromMap() {
			mapLoads++
			if ins.Reference() != eventMapName {
				t.Errorf("program references map %q; want %q", ins.Reference(), eventMapName)
			}
		}
	}
	if mapLoads != 1 {
		t.Errorf("program loads %d maps; want 1", mapLoads)
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		var encoded bytes.Buffer
		if err := prog.Instructions.Marshal(&encoded, order); err != nil {
			t.Fatalf("encode %s eBPF instructions: %v", order, err)
		}
	}
}

func TestWatchCanceledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Watch(ctx, func(Event) error {
		t.Fatal("canceled watcher emitted an event")
		return nil
	}); err != nil {
		t.Fatalf("canceled watcher failed: %v", err)
	}
}
