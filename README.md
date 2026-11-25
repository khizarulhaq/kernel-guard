# Kernel Guard

Kernel Guard is a planned observe-only Linux security monitor. It aims to turn selected kernel events into local JSON logs that operators can inspect or forward to other tools.

**Status:** Design stage. This repository contains the project plan only; there is no monitor to build or run yet.

## First milestone

Capture successful process executions on a Linux test VM:

```text
sched_process_exec → eBPF ring buffer → Go collector → JSON Lines
```

The eBPF program will use C, libbpf, and CO-RE on a supported BTF-enabled kernel. The `sched_process_exec` tracepoint reports successful executions, not failed attempts. Each record will include a monotonic timestamp, PID, parent PID, UID, and executable name. The parent PID is a snapshot, not a durable lineage identifier. The first version will not collect arguments or environment variables.

The collector will expose a ring-buffer loss counter so dropped events are visible. Initial tests will use benign parent/child processes and bursts of executions on a disposable VM.

## Roadmap

1. Document kernel compatibility, toolchain requirements, and the privileges needed to load and attach the monitor.
2. Validate observe-only process telemetry, attribution, and loss reporting.
3. Add module load/unload and `ptrace` telemetry, distinguishing attempts from observed syscall results where possible.
4. Add local rules, allowlists, packaging, and SIEM forwarding. Evaluate any BPF LSM enforcement separately from the monitor.

## Security limits

Telemetry is evidence of activity, not proof of an exploit. Events can be dropped, rules can generate false positives, and a compromised kernel can undermine an in-kernel monitor. Kernel Guard is intended to complement kernel patching and system hardening, not replace them.
