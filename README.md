# Kernel Guard

Kernel Guard is a planned observe-only Linux security monitor. It aims to turn selected kernel events into local JSON logs that operators can inspect or forward to other tools.

**Status:** The default command is a read-only capability probe. The optional `watch-exec` command observes successful program executions without blocking them.

## Run the kernel probe

On Linux with Go 1.26 or newer, run from the repository root:

```sh
go run ./cmd/kernel-guard
go test ./...
```

The probe calls `uname(2)` for the kernel release and machine architecture. It reads one byte from `/sys/kernel/btf/vmlinux` and checks for readable `sched_process_exec` metadata in tracefs, with a fallback to the legacy debugfs path. No `sudo` is needed. Missing or inaccessible metadata describes what the current process can see at those paths, not whether the kernel supports the feature. A readable file does not prove eBPF can be loaded or attached.

## Watch successful program executions

`sched_process_exec` is a tracepoint: a notification the Linux kernel emits when a process successfully starts running a new program. It does not fire on failed attempts, and an existing process can exec a new program without changing its process ID (PID).

```text
Kernel notification → small eBPF program → shared queue → Go → terminal
```

All source is Go. `cilium/ebpf` turns the Go instruction list into code the Linux kernel can load. The small kernel program puts the PID, short task name (`comm`), and numeric user ID (`uid`) into a ring buffer, a fixed-size queue. The Go command reads that queue and prints each record. `uid` is the process's real user ID in the host's initial user namespace, not its effective user ID, which is used in permission checks. The task name can be truncated and isn't a full executable path. The watcher collects no arguments or environment variables. Events can be dropped if the queue fills; this version does not count drops.

### JSON Lines output

`watch-exec` prints human-readable text by default. Use `kernel-guard watch-exec --json` to write one JSON object per event to standard output:

```json
{"schema_version":1,"event":"exec","pid":1234,"comm":"sleep","uid":1000}
```

`schema_version` identifies the record format. `event` is `exec` for a successful program execution, `pid` is the numeric process ID, and `comm` is the same short task name shown in text mode. New records include `uid`; older version 1 records may omit it. A missing `uid` is not the same as `uid: 0` (root in the host's initial user namespace). Errors still go to standard error, so they do not become JSON records. The flag changes only how Go prints the data, not what the kernel collects or what permissions the watcher needs.

### Live smoke test (disposable Linux VM)

Use a VM with eBPF ring buffer and tracepoint support. Build without `sudo`. Only run the watcher with elevated privileges on an approved test VM:

```sh
build_dir=$(mktemp -d)
go build -o "$build_dir/kernel-guard" ./cmd/kernel-guard
sudo "$build_dir/kernel-guard" watch-exec
```

With the watcher running, use a second terminal:

```sh
/usr/bin/sleep 5 &
child=$!
printf 'Expected PID: %s, real UID: %s\n' "$child" "$(id -ru)"
wait "$child"
```

Look for `exec pid=<expected PID> comm="sleep" uid=<expected UID>` among the system-wide events. Press Ctrl+C in the watcher terminal to stop it and detach. `go test ./...` checks the event format and instruction encoding without privileges; it does not replace this live test.

## Roadmap

1. Document kernel compatibility, toolchain requirements, and the privileges needed to load and attach the monitor.
2. Validate live exec telemetry, then add process lineage and event-loss reporting.
3. Add module load/unload and `ptrace` telemetry, distinguishing attempts from observed syscall results where possible.
4. Add local rules, allowlists, packaging, and SIEM forwarding. Evaluate any BPF LSM enforcement separately from the monitor.

## Security limits

Telemetry is evidence of activity, not proof of an exploit. Events can be dropped, rules can generate false positives, and a compromised kernel can undermine an in-kernel monitor. Kernel Guard is intended to complement kernel patching and system hardening, not replace them.
