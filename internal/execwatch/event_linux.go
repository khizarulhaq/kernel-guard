package execwatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// The kernel writes a native-endian 32-bit PID followed by a 16-byte task name.
const (
	commOffset = 4
	commSize   = 16
	eventSize  = commOffset + commSize
)

// Event describes a successful program execution, not an attempt or a full executable path.
type Event struct {
	PID  uint32
	Comm string
}

func decodeEvent(raw []byte) (Event, error) {
	if len(raw) != eventSize {
		return Event{}, fmt.Errorf("exec event has %d bytes; expected %d", len(raw), eventSize)
	}
	comm := raw[commOffset:]
	if end := bytes.IndexByte(comm, 0); end >= 0 {
		comm = comm[:end]
	}
	return Event{PID: binary.NativeEndian.Uint32(raw[:commOffset]), Comm: string(comm)}, nil
}
