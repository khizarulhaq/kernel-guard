package execwatch

import (
	"context"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	tracepointGroup = "sched"
	tracepointName  = "sched_process_exec"
)

// Watch attaches an observe-only program and delivers exec events until ctx is canceled.
func Watch(ctx context.Context, emit func(Event) error) error {
	if ctx.Err() != nil {
		return nil
	}

	collection, err := ebpf.NewCollection(newCollectionSpec())
	if err != nil {
		return fmt.Errorf("load eBPF program and event buffer: %w", err)
	}
	defer collection.Close()

	reader, err := ringbuf.NewReader(collection.Maps[eventMapName])
	if err != nil {
		return fmt.Errorf("open event buffer: %w", err)
	}
	defer reader.Close()

	attachment, err := link.Tracepoint(tracepointGroup, tracepointName, collection.Programs[programName], nil)
	if err != nil {
		return fmt.Errorf("attach to %s/%s: %w", tracepointGroup, tracepointName, err)
	}
	defer attachment.Close()

	// Closing the reader wakes it even when no new events are arriving.
	stop := context.AfterFunc(ctx, func() { _ = reader.Close() })
	defer stop()

	var record ringbuf.Record
	for ctx.Err() == nil {
		if err := reader.ReadInto(&record); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) && ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read exec event: %w", err)
		}
		event, err := decodeEvent(record.RawSample)
		if err != nil {
			return err
		}
		if err := emit(event); err != nil {
			return fmt.Errorf("output exec event: %w", err)
		}
	}
	return nil
}
