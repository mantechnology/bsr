# Filesystem check timeout

`bsrsetup check-fs <minor> --timeout=<seconds>` sets the filesystem check execution limit.
The default is unlimited: omitting the option or specifying `0` waits until
the check completes. Positive integers from 1 through 86400 set a limit in
seconds. This option is available on Windows and Linux from BSR 1.7.14.0.

To use it during forced promotion:

```
bsradm primary r0 --force --check-fs-timeout=600
```

The value applies to each checked volume. Repeated options use the last value
for every resource in the invocation. `--check-fs-timeout` requires `--force`.
`--skip-check-fs` continues to skip the check. Both `bsradm` and `bsrsetup`
must be updated to use the new unlimited default and timeout options.
When no timeout option is specified, `bsradm` sends no timeout argument and
`bsrsetup` uses its own default. Unsupported options fail rather than bypass
the check.

For a positive limit, the outer check-fs command watchdog allows 30 additional
seconds for startup and cleanup. Omitting the option or specifying `0` disables
both the checker timer and the outer watchdog. This does not change timeouts
of other commands. Multiple volumes
are checked sequentially, so the entire promotion can take longer than one
volume's limit. Higher-level HA command limits must allow this execution time.

On timeout, stderr and `bsrsetup.log` report the configured limit, elapsed
monotonic time, checker output path and the last available percentage-bearing
output record. The original record preserves stage and overall percentages;
it is not interpreted as a single overall percentage. If no usable record is
available, the progress is reported as `unavailable`. Progress is diagnostic
only and never extends the limit. UTF-16/binary, overlong, or unavailable output
may not yield a progress record. The raw CHKDSK output remains available.

On Linux the journal and filesystem checking stages share one deadline per
volume when a positive limit is set. Timeout stops the checker process group,
including fsck helpers. Tools without percentage output report progress as
unavailable.

On Linux, SIGINT, SIGTERM, SIGHUP, or termination of the calling process
also stops the checker group and any active timer, including during unlimited
waiting. A timeout or canceled check aborts forced promotion even when
`--full-sync-on-fail` is specified. That option continues promotion with full
sync only after an ordinary filesystem check failure.
