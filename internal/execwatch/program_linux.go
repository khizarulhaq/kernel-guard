package execwatch

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	eventMapName = "exec_events"
	programName  = "watch_exec"
	bufferSize   = 64 * 1024

	// The eBPF program uses 24 bytes of scratch space, starting on an 8-byte boundary.
	eventStackOffset = -24
)

func newCollectionSpec() *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			eventMapName: {
				Name:       eventMapName,
				Type:       ebpf.RingBuf,
				MaxEntries: bufferSize,
			},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			programName: {
				Name:         programName,
				Type:         ebpf.TracePoint,
				License:      "GPL",
				Instructions: execInstructions(),
			},
		},
	}
}

// These Go expressions describe eBPF instructions; Go itself runs in user space.
// RFP points to the program's scratch stack, R1–R5 are helper arguments, and R0 holds the result.
func execInstructions() asm.Instructions {
	return asm.Instructions{
		// Initialize the record so no uninitialized bytes can reach user space.
		asm.Mov.Imm(asm.R0, 0),
		asm.StoreMem(asm.RFP, eventStackOffset, asm.R0, asm.DWord),
		asm.StoreMem(asm.RFP, eventStackOffset+8, asm.R0, asm.DWord),
		asm.StoreMem(asm.RFP, eventStackOffset+16, asm.R0, asm.DWord),

		// Linux packs the process ID in the high 32 bits and the thread ID in the low 32 bits.
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.StoreMem(asm.RFP, eventStackOffset, asm.R0, asm.Word),

		// Copy the kernel's short task name (comm) into the record after the process ID.
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, eventStackOffset+commOffset),
		asm.Mov.Imm(asm.R2, commSize),
		asm.FnGetCurrentComm.Call(),

		// The helper packs the real UID into the low 32 bits and the GID into the high 32.
		// A 32-bit store keeps only the UID.
		asm.FnGetCurrentUidGid.Call(),
		asm.StoreMem(asm.RFP, eventStackOffset+uidOffset, asm.R0, asm.Word),

		// Publish: queue, record address, record length, and default flags.
		// If the queue is full, the helper drops the record rather than waiting.
		asm.LoadMapPtr(asm.R1, 0).WithReference(eventMapName),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, eventStackOffset),
		asm.Mov.Imm(asm.R3, eventSize),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnRingbufOutput.Call(),

		// Return 0; this program only observes and cannot veto an execution.
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
}
