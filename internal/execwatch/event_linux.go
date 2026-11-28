package execwatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// The kernel writes a 32-bit PID, a 16-byte task name, and a 32-bit UID.
// Both integers use the machine's byte order.
const (
	commOffset = 4
	commSize   = 16
	uidOffset  = commOffset + commSize
	eventSize  = uidOffset + 4
)

// Event describes a successful program execution, not an attempt or a full executable path.
type Event struct {
	PID  uint32
	Comm string
	UID  uint32 // Real user ID in the host's initial user namespace.
}

func decodeEvent(raw []byte) (Event, error) {
	if len(raw) != eventSize {
		return Event{}, fmt.Errorf("exec event has %d bytes; expected %d", len(raw), eventSize)
	}
	comm := raw[commOffset:uidOffset]
	if end := bytes.IndexByte(comm, 0); end >= 0 {
		comm = comm[:end]
	}
	return Event{
		PID:  binary.NativeEndian.Uint32(raw[:commOffset]),
		Comm: string(comm),
		UID:  binary.NativeEndian.Uint32(raw[uidOffset:]),
	}, nil
}
