# Incompatibilities with systemd

Pico-init reads systemd unit files unmodified, but it implements a small
subset of what they can say. This document is for the author of a unit file
or the maintainer of a package that ships one: it lists the unit types
pico-init has, every directive it honours, what happens to everything else,
and the places where a directive it does honour behaves differently from
systemd. The directive tables are taken from the handler table in
`src/unit-parse.c`; a directive that is not in them is not implemented. The
last section before the references covers `.network` files.

## Unit types

| Type       | Supported | Notes                                             |
|------------|-----------|---------------------------------------------------|
| `.service` | yes       | Templates and instances included.                 |
| `.socket`  | yes       | `Accept=yes` and `Accept=no`.                     |
| `.target`  | yes       | `[Unit]` and `[Install]` only.                    |
| `.mount`, `.swap`, `.timer`, `.path`, `.device`, `.scope`, `.slice`, `.automount` | no | Not loaded. |

A file with an unsupported suffix is never loaded as a unit. `/etc/fstab` is
handled by PID 1 itself at boot instead of through generated mount units.

A dependency on a unit of an unsupported type is not followed. A valid
unit name with such a suffix is logged as ignored and recorded as degraded
(see below), for example as `Wants=.mount`.

A `[Service]` directive in a non-service unit, or a `[Socket]` directive in a
non-socket unit, is logged as misplaced and ignored. It is not recorded as
degraded.

A unit file is found by name in `/etc/systemd/system`,
`/run/systemd/system` and `/usr/lib/systemd/system`; the first directory that
has the name decides. [Drop-in files](#drop-in-files) change a unit without
replacing its file.

Masking works as in systemd: a symlink to `/dev/null` (or any device node)
or an empty regular file masks the unit and shadows a fragment in a later
directory. A symlink to a differently named unit of the same type is an
alias. An instance without a fragment of its own, such as
`serial-getty@ttyUSB0.service`, loads through its template.

## Drop-in files

A drop-in is a `.conf` file in a directory named after the unit with `.d`
appended. It is parsed after the unit file by the same parser, so it takes
the sections and directives the unit file takes, and a bad line is reported
with the drop-in's file name and line number. A drop-in is how an image or an
administrator changes one setting of a packaged unit. For example, this runs
`logd` with its output discarded without a patched copy of its unit:

```
# /etc/systemd/system/logd.service.d/10-stdout.conf
[Service]
StandardOutput=null
```

For `foo-bar.service` the directories read are `foo-bar.service.d`, the
dash-truncated `foo-.service.d` and the type-level `service.d`. An instance
such as `foo-bar@x.service` also reads its template's directory
(`foo-bar@.service.d`) and the truncated names of both (`foo-.service.d`,
`foo-@x.service.d`, `foo-@.service.d`). Each is looked for in
`/etc/systemd/system`, `/run/systemd/system` and `/usr/lib/systemd/system`.

- Only files ending in `.conf` are read; names starting with a dot are
  skipped.
- A file name that occurs in several directories is read from one of them
  only. The earliest of the three search directories wins; within one search
  directory the unit's own directory wins over its template's and the
  truncated ones; every `service.d` loses to all of those. An empty file or
  a link to `/dev/null` under a name therefore cancels the file of that
  name in a later directory.
- The files that remain are applied sorted by file name, whichever
  directory they are in, so `10-a.conf` from `/usr/lib` is applied before
  `20-b.conf` from `/etc`. A directive set by several files takes the last
  value; a list directive collects every line.
- An empty assignment resets a list directive: `ExecStart=` before a new
  `ExecStart=` replaces the command, and `ExecStartPre=`, `ExecStop=`,
  `ExecStopPost=`, `ExecReload=`, `Environment=`, `EnvironmentFile=` and
  the `Condition*=` lines are cleared the same way. An empty `Requires=`,
  `Wants=`, `Before=`, `After=` or `Conflicts=` removes nothing: those
  edges are never taken back (see [Reload of the manager](#reload-of-the-manager)).
- Without a unit file there is no unit. A service, socket or target whose
  directory exists but whose file does not stays not found, as in systemd,
  and its drop-ins are not read. A masked unit stays masked.
- The directories of a unit's other names are not read: `default.target` is
  an alias of the target it links to, and only that target's own name counts.
- A drop-in that cannot be opened is skipped with a warning and the unit
  still loads.

Each search directory is listed once per load or reload, and only
directories that exist are opened, so the cost on a small board is a few
`readdir()` calls at boot. `picoctl daemon-reload` and `SIGHUP` read the
drop-ins again. `picoctl status` shows them in the `Drop-In:` block, `picoctl
show` as `DropInPaths=` and `picoctl cat` prints them after the unit file.
`pico-unit-lint` applies the drop-ins found in the trees it is given.
`picoctl edit` and `picoctl revert` are refused: drop-ins are plain files.

## How an unsupported directive is handled

An unknown directive does not stop a unit from loading. The parser drops it
and adds its name, exactly as written and without the section, to the unit's
degradation record. The record is deduplicated and kept in order of
appearance. A directive is also "unknown" when it is spelled correctly but in
a section where pico-init has no handler for it, and every directive inside
an unrecognised section (`[Timer]`, `[Mount]`, `[Path]`) is recorded the
same way.

The record is visible in three places:

- PID 1 logs one warning per unit when the unit is loaded:
  `<unit>: <n> directives not implemented by pico-init dropped: <list>`.
  The `file:line` message for an unknown directive is at debug level; a
  known directive that degrades (such as `Type=dbus`) also logs its own
  warning.
- After the boot settles, PID 1 logs one summary line with the number of
  degraded units and dropped directives, or that none were degraded.
- `picoctl show <unit>` prints the record as a space-separated
  `Degraded-Directives=` line, empty when every directive was honoured.

```
$ picoctl show foo.service | grep Degraded
Degraded-Directives=Type=dbus BusName ProtectSystem
```

The same parser is available at build time as `pico-unit-lint`, which loads
every unit under the given directories without booting anything:

```sh
pico-unit-lint [OPTIONS...] DIR...
```

It prints one line per finding and a summary:

```
foo.service: 2 dropped: ProtectSystem PrivateTmp
bar.service: FAILED TO LOAD
pico-unit-lint: 31 units in tree, 1 degraded (2 directives dropped), 1 failed to load
```

Templates are loaded as `foo@lint.service` and reported under the template's
own name. `--verbose` also lists units with nothing dropped. The exit status
is 0 with no findings, 1 with any finding unless `--warn-only` is given, and
2 when a directory could not be scanned or the command line is wrong. A
masked unit does not load and is reported as `FAILED TO LOAD`.

The options of `systemd-analyze verify` that make sense for a directory lint
are accepted. `-q`/`--quiet` omits the summary line, `--root=PATH` resolves
each `DIR` below `PATH`, `--instance=NAME` sets the instance name templates
are loaded under (default `lint`), and `--version` and `--help` work. `--system`
and `--no-pager` are accepted and change nothing. `--recursive-errors=MODE`
(`yes`, `no`, `one`, or `help` to list them), `--man[=BOOL]` and
`--generators[=BOOL]` are validated and ignored: only units in the tree are
reported, man pages are not checked and no generator runs. `--user`,
`--global`, `--image` and `--image-policy` would change what is verified and
exit 2. The arguments are directories, not unit files.

A drop is silent in one respect that matters: a dropped directive is treated
as absent. An unrecognised `Condition*=` or `Assert*=` line is not
evaluated, so the unit starts as if the condition held. A dropped sandboxing
or resource-control directive leaves the service unconfined.

## Directives that are honoured

### [Unit]

| Directive                   | Notes                                           |
|-----------------------------|-------------------------------------------------|
| `Description=`              | Specifiers expanded, `%I` included.             |
| `Requires=`, `Wants=`       | Whitespace-separated names.                     |
| `Before=`, `After=`         |                                                 |
| `Conflicts=`                |                                                 |
| `DefaultDependencies=`      | Boolean. See [Default dependencies](#default-dependencies). |
| `ConditionPathExists=`      | See [Conditions](#conditions).                  |
| `ConditionPathIsDirectory=` | See [Conditions](#conditions).                  |
| `ConditionDirectoryNotEmpty=` | See [Conditions](#conditions).                |
| `ConditionKernelCommandLine=` | See [Conditions](#conditions).                |
| `StartLimitIntervalSec=`, `StartLimitBurst=` | See [Start limit](#start-limit). `StartLimitInterval=` is accepted as the old spelling. |

Dependency tokens are expanded with `%n %N %p %i` per token. `%I` is not
available in dependency names. A token that is not a valid unit name is
logged and skipped.

### [Service]

| Directive               | Values and notes                                |
|-------------------------|-------------------------------------------------|
| `Type=`                 | `simple`, `exec`, `oneshot`, `forking`, `notify`; `dbus`, `idle` and `notify-reload` degrade. |
| `ExecStart=`            | One command. A second line replaces the first; an empty value clears it. |
| `ExecStartPre=`         | List; each line appends, an empty value resets. |
| `ExecCondition=`        | List.                                           |
| `ExecStop=`             | List.                                           |
| `ExecStopPost=`         | List.                                           |
| `ExecReload=`           | List. Runs on `picoctl reload` while the unit is active; `$MAINPID` is set; `TimeoutStartSec=` bounds the whole list. |
| `Environment=`          | Quoting and C escapes as in `ExecStart=`; accumulates. |
| `EnvironmentFile=`      | Absolute path, optional leading `-`; accumulates. Values are unquoted as by the shell; a file over 4 MiB is refused. |
| `User=`, `Group=`       | Name or numeric id, resolved at each start.     |
| `SupplementaryGroups=`  | List; accumulates.                              |
| `PIDFile=`              | Relative paths are taken under `/run/`.         |
| `GuessMainPID=`         | Boolean.                                        |
| `Restart=`              | `no`, `on-success`, `on-failure`, `on-abnormal`, `on-watchdog`, `on-abort`, `always`. |
| `RestartSec=`           | Time span.                                      |
| `StartLimitIntervalSec=`, `StartLimitBurst=` | As in [Unit]. systemd accepts `StartLimitInterval=` and `StartLimitBurst=` here; `StartLimitIntervalSec=` is accepted too. |
| `RemainAfterExit=`      | Boolean.                                        |
| `TimeoutStartSec=`      | Time span or `infinity`.                        |
| `TimeoutStopSec=`       | Time span or `infinity`.                        |
| `TimeoutSec=`           | Time span or `infinity`. Sets `TimeoutStartSec=` and `TimeoutStopSec=`; a later assignment of either overrides its half. |
| `StandardInput=`        | `socket`, `tty`, `tty-force`, `tty-fail`.       |
| `StandardOutput=`, `StandardError=` | `inherit`, `journal`, `syslog`, `null`, and the `+console` spellings. |
| `TTYPath=`              | Absolute path; full specifiers.                 |
| `Delegate=`             | Boolean or controller list.                     |
| `DelegateSubgroup=`     | Valid cgroup name.                              |
| `KillMode=`             | `control-group`, `mixed`, `process`, `none`.    |
| `KillSignal=`           | Signal name, with or without `SIG`, or number.  |
| `SendSIGHUP=`           | Boolean.                                        |
| `SendSIGKILL=`          | Boolean.                                        |

### [Socket]

| Directive          | Values and notes                                        |
|--------------------|---------------------------------------------------------|
| `ListenStream=`    | An absolute path (AF_UNIX) or a bare port number.       |
| `ListenDatagram=`  | Same.                                                   |
| `Service=`         | A `.service` name. Not allowed with `Accept=yes`.       |
| `Accept=`          | Boolean.                                                |
| `SocketMode=`      | Octal, at most `7777`.                                  |
| `Backlog=`         | Positive integer.                                       |
| `MaxConnections=`  | Positive integer; used with `Accept=yes`, default 64.   |

### [Install]

| Directive      | Notes                                                    |
|----------------|----------------------------------------------------------|
| `WantedBy=`    | Applied by `picoctl enable` and by presets.              |
| `RequiredBy=`  | Same.                                                    |

`Alias=`, `Also=` and `DefaultInstance=` are recorded as degraded.

### Specifiers

`%n`, `%N`, `%p`, `%i`, `%I` and `%%` are expanded. Any other specifier
(`%t`, `%u`, `%H`, `%f`, ...) is passed through literally, including the
percent sign. `%I` is available where the value is free text or a path:
`Description=`, the words of `Exec*=` lines, `Environment=`,
`EnvironmentFile=`, `SupplementaryGroups=`, `PIDFile=` and `TTYPath=`.

## Directives that degrade

These are handled, but not completely. Each one adds an entry to the
degradation record.

| Written                    | Behaviour                                       | Record |
|----------------------------|-------------------------------------------------|--------|
| `Type=dbus`                | Runs as `simple`. There is no bus, so readiness is never waited for. | `Type=dbus` |
| `Type=idle`                | Runs as `simple`; the start delay is not implemented. | `Type=idle` |
| `Type=notify-reload`       | Runs as `notify`. `ExecReload=` runs, but the reload signal and the `RELOADING=1`/`READY=1` handshake do not; `RELOADING=1` is logged and otherwise ignored. | `Type=notify-reload` |
| `StandardInput=` other than the four above (`null`, `file:`, `data`, ...) | Ignored. | `StandardInput` |
| `StandardOutput=`, `StandardError=` with another value (`console`, `tty`, `kmsg`, `file:`, `socket`, ...) | Ignored. | the directive name |
| `TTYPath=` not absolute    | Ignored.                                        | `TTYPath` |
| `RestartSec=`, `TimeoutStartSec=`, `TimeoutStopSec=`, `TimeoutSec=`, `StartLimitIntervalSec=`, `StartLimitBurst=` that do not parse | Ignored, the previous value is kept. | the directive name followed by `=` |
| A second `ExecStart=`      | Replaces the first.                             | `ExecStart=multiple` |
| `Exec*=` with a `@`, `+`, `!` or `:` prefix | The whole line is ignored.      | `ExecStart=@` (and so on, with the directive and prefix) |
| `Requires=`, `Wants=`, `Before=`, `After=`, `Conflicts=` naming an unsupported unit type | Dependency not followed. | `Wants=.mount` (and so on) |

A `StandardInput=` degradation has one further effect: a socket with
`Accept=yes` refuses connections for an instance of a service whose
`StandardInput=` degraded, because the instance would otherwise run with the
console on stdin instead of the connection.

Some invalid values are logged and ignored without being recorded:
`DefaultDependencies=`, `KillMode=`, `KillSignal=`, `SendSIGHUP=`,
`SendSIGKILL=`, `RemainAfterExit=`, `GuessMainPID=`, `Delegate=`,
`DelegateSubgroup=`, `User=`, `Group=`, a
`ConditionPath*=` or `ConditionDirectoryNotEmpty=` that is not absolute, an
empty `ConditionKernelCommandLine=`, a socket `Service=`, `Accept=`,
`SocketMode=`, `Backlog=`, `MaxConnections=`, a `ListenStream=` or
`ListenDatagram=` that is neither a path nor a port, an
`EnvironmentFile=` that is not absolute, and an `Exec*=` path that is neither
absolute nor a plain executable name. A bad `Restart=` value falls back to
`no`. For `Exec*=`, a rejected line leaves the previous list as it was, and
an `ExecStart=` that never parses leaves the unit without a command, which
is a load failure (below).

## Values that change meaning

- **Time spans** accept one number with an optional unit of `us`, `ms`, `s`,
  `min`, `m` or `h`, or `infinity`. A plain number is seconds. Compound
  spans such as `1min 30s` and other unit names such as `sec` or `d` are
  not accepted and trip the degradation above.
- **`TimeoutStartSec=0`, `TimeoutStopSec=0` and `TimeoutSec=0`** mean `infinity`, as in
  systemd. `RestartSec=0` means restart immediately.
- **Defaults** are 90 seconds for both timeouts, 100 ms for `RestartSec=`,
  and 5 starts in 10 seconds for the start limit. There is no
  `DefaultStartLimitIntervalSec=` or `DefaultStartLimitBurst=`, because there
  is no `system.conf`.
- **`Delegate=`** with a list of controllers is parsed, with names pico-init
  does not know skipped. An empty value delegates with no controllers.
  `DelegateSubgroup=` is honoured as described in
  [CGROUP_DELEGATION.md](CGROUP_DELEGATION.md).
- **`StandardOutput=syslog`, `journal+console` and `syslog+console`** all
  behave as `journal`; there is no console copy.
- **The service that reads `/run/logd/stdout`**, the activation target of
  the socket unit bound at that path, always has `/dev/null` on stdout and
  stderr; an explicit `StandardOutput=journal` or `StandardError=journal`
  on that service is not honoured.
- **`Restart=on-watchdog`** parses and never fires, because there is no
  per-service watchdog. `Restart=on-abnormal` also restarts on pico-init's
  own setup failures (exit codes 200 to 222, for example a missing
  `ExecStart=` binary), which systemd treats as an ordinary exit code.
- **`Exec*=` command lines** take only the `-` prefix, and it must be glued
  to the path: `ExecStart=- /bin/true` is rejected. A bare executable name
  without a slash is accepted and searched at start time; a relative path
  containing a slash is rejected.
- **`ExecCondition=`** exit status 1 to 254 skips the start cleanly and does
  not trigger `Restart=`; 255, a signal or a setup failure fails the unit.
- **`ListenStream=`/`ListenDatagram=`** take a path or a decimal port from 1
  to 65535 only. `host:port`, `[::]:port`, abstract (`@name`) addresses and
  the other `Listen*=` directives are not accepted. A bare port is bound
  dual-stack when the kernel has IPv6 and IPv4 otherwise.
- **Socket activation limits** are fixed: 20 activations per 2 seconds, 200
  with `Accept=yes`. `Backlog=` defaults to the largest value, which the
  kernel clamps to `net.core.somaxconn`.
- **`SocketMode=`** is applied exactly; the umask does not alter it.
- **A socket's `AF_UNIX` path is unlinked when the socket stops**, if it is
  the file the unit created.

### Conditions

`ConditionPathExists=`, `ConditionPathIsDirectory=`,
`ConditionDirectoryNotEmpty=` and `ConditionKernelCommandLine=` exist; every
other `Condition*=` and every `Assert*=` is dropped. Each assignment is one
value, not a list. A path value must be absolute. Repeated lines accumulate.
A leading `|` makes a condition triggering and a `!` after it negates it, as
in systemd: every non-triggering condition must hold, and when there are
triggering ones at least one of them must hold too. An empty value resets all
conditions of the unit, whatever the directive. They are evaluated when the
unit is about to start, not when it is loaded, and a failed condition
completes the start job successfully without running anything; units that
require or are ordered after it still start. Specifiers are not expanded in the
value, so a template cannot use `ConditionPathExists=/dev/%I`.

- `ConditionDirectoryNotEmpty=` is true for a directory (or a link to one)
  with at least one entry that is not hidden or a backup file: names starting
  with `.` or ending in `~`, `lost+found`, `aquota.user`, `aquota.group` and
  names ending in the suffixes `.ignore`, `.rpmnew`, `.rpmsave`, `.rpmorig`,
  `.dpkg-*`, `.ucf-*`, `.swp`, `.bak`, `.old` and `.new` are ignored, as in
  systemd's `dir_is_empty()`. A missing path or a path that is not a
  directory is false; a directory that cannot be read counts as not empty,
  as in systemd.
- `ConditionKernelCommandLine=` takes a word or `key=value`. A word is true
  when the command line has it as a key, with or without a value; `key=value`
  is true only for that exact word. The file `/proc/cmdline` is read at each
  evaluation and split like systemd splits it: white space separates, single
  and double quotes group and are removed. A missing or unreadable file is an
  empty command line, so a negated condition holds (systemd skips the unit
  instead). `-` and `_` are different characters, as in systemd. Differences: a backslash escape inside a word is
  decoded where systemd keeps it; an unterminated quote drops the rest of the
  line where systemd takes it as one word; a container's `/proc/1/cmdline` is
  not consulted.

## Behaviours that differ

### A unit fails to load

These are refused at load time and the unit is left in the `error` load
state; `pico-unit-lint` reports them as `FAILED TO LOAD`.

- `Type=` is any value other than `simple`, `exec`, `oneshot`, `forking`,
  `notify`, `notify-reload`, `dbus` or `idle`. It is a failure and not a
  fallback to `simple` because any other type changes when the service
  counts as started, and everything ordered after it would start too early.
- A service has no usable `ExecStart=`: none was given, or every line was
  rejected by the rules above.
- `Type=oneshot` with `Restart=always` or `Restart=on-success`. Other
  `Restart=` values are allowed with `oneshot`.
- A socket without any `ListenStream=` or `ListenDatagram=`.
- A socket whose paired service cannot be resolved. The pairing is by
  suffix swap, or `Service=`.
- `Accept=yes` combined with `Service=`, or with any `ListenDatagram=`.

### Reload of the manager

`picoctl daemon-reload` and `SIGHUP` re-read the fragments and drop-ins of
loaded units and find new unit files and new `.wants`/`.requires` symlinks. They do not
start anything, and they skip:

- socket units;
- a unit with a job or a control process in flight, which picks the change
  up at the next reload;
- the `Requires=`, `Wants=`, `Before=`, `After=` and `Conflicts=` lines of a
  changed unit or drop-in, whose edges stay as loaded;
- a unit whose file is now gone, masked or invalid, which keeps its current
  configuration and logs a warning.

Presets are not re-evaluated by a reload.

### Reloading a service

`picoctl reload` runs the `ExecReload=` lines of an active service as a
reload job. The main process is not touched. Each line runs as a control
process with the service's `User=`, `Group=`, environment and cgroup, and
`$MAINPID` and `${MAINPID}` expand to the main pid while one is known. A
service held up by `RemainAfterExit=` can be reloaded too.

- A service without `ExecReload=` is refused with `Job type reload is not
  applicable for unit X.`, as systemd does. A service that is not active
  ends the job as `invalid`, and picoctl prints `X is not active, cannot
  reload.`
- The lines run in order and the first failure ends the list; a line
  prefixed with `-` counts as a success. A failed reload fails the job and
  nothing else: the unit stays active, `Result=` is untouched and `Restart=`
  does not fire. The outcome is in `ReloadResult=` of `picoctl show`.
- `TimeoutStartSec=` bounds the whole list, where systemd arms it again for
  every line. On expiry only the running line is killed, with `SIGKILL`,
  whatever `KillMode=` says.
- A stop during a reload signals the main and control processes at once and
  does not run `ExecStop=`.
- A reload is merged into the job the unit already has instead of replacing
  it. A start that has not run yet on an active unit becomes the reload, any
  other start and a restart are kept, and a reload that arrives while one is
  running makes it run once more. Every waiting client gets the result. A
  reload job that a stop or restart request replaces reports `canceled`,
  where systemd merges a restart into it.
- A reload is refused with `invalid` while a stop job is pending, where
  systemd cancels the stop. During a pending shutdown it is refused as
  `shutting-down`.
- `reload-or-restart` reloads an active service that has `ExecReload=`,
  starts one that is not active and restarts one without `ExecReload=`.
  `try-reload-or-restart` and its aliases reload an active service that has
  `ExecReload=`, restart one without it that is active or activating, and
  leave any other alone. Both are decided by PID 1 when the request arrives.
- `is-active` accepts `reloading` as well as `active`, and `list-jobs` shows
  the reload job as `running`.
- A reload does not re-read `PIDFile=`. `ExecReloadPost=`,
  `PropagatesReloadTo=` and `ReloadPropagatedFrom=` are not supported.
- `$MAINPID` is also set for `ExecStop=` and `ExecStopPost=` while the main
  process is alive; before it was unset there.

### Start limit

A service may be started `StartLimitBurst=` times (default 5) within a
`StartLimitIntervalSec=` window (default 10 s). The window is fixed, as in
systemd: it opens at the first start and the count restarts only when the
interval has passed, so a successful start does not reset it. A start over
the limit is refused, the service ends `failed` with `Result=start-limit-hit`
and `Restart=` stops. The check runs when a start is attempted, not when a
restart is scheduled, so `RestartSec=` only spaces the attempts: a service
that fails at once with `RestartSec=6s` needs a `StartLimitIntervalSec=`
longer than the default, such as `StartLimitIntervalSec=60` with
`StartLimitBurst=3`, to end in the failed state.

- An interval or a burst of 0 disables the limit.
- `infinity` is not a disable: the window never expires, so the limit caps
  the starts for as long as the unit stays loaded. `picoctl reset-failed`
  clears the window of a failed unit.
- An empty assignment does not parse, as in systemd: it is recorded like
  any bad value and the previous value is kept.
- A reload picks up changed values and leaves the running window alone.
- `StartLimitAction=` is not implemented and is recorded as dropped. There
  is no emergency action: a unit that hits the limit stays failed and the
  system keeps running.
- On a unit that is not a service the settings are recorded as dropped.

### Default dependencies

Pico-init adds two implicit orderings at boot, after the unit files are
loaded and before the ordering graph is checked for cycles:

- A target gets `After=` on every unit it pulls in with `Wants=` or
  `Requires=`.
- A service gets `After=sockets.target`, when that target exists.

`DefaultDependencies=no` skips the ordering: for a service on the service
itself, for a target on either the target or the unit it pulls in (so a target
does not wait for a `DefaultDependencies=no` unit it pulls in). `yes` (the
default) keeps it. The directive takes the usual boolean spellings; an invalid
value is logged and ignored. An `After=` or `Before=` written in a unit file
between the same two units is kept and the default is not added.

Systemd's other default dependencies are not added whatever the setting:
`Requires=` and `After=` on `sysinit.target`, `After=` on `basic.target`,
`Before=` and `Conflicts=` on `shutdown.target`, and the socket, timer and
mount rules. A unit that needs an ordering against those targets states it.
The directive therefore never removes an ordering a unit file wrote. On a
socket unit it only stops the target that pulls it in, such as
`sockets.target`, from waiting for it.

### Presets

Presets from `/etc/systemd/system-preset` and
`/usr/lib/systemd/system-preset` are applied by PID 1 on the first boot
only, which is the boot that has to create `/etc/machine-id` because it is
missing, empty or unparseable. After that the decision lives in the
`.wants` and `.requires` symlinks, which the first boot writes, and presets
are not consulted again. systemd applies presets in `systemctl preset-all`
at image build time or provisioning time; here the first boot does it
because there is no other time.

Rules are matched as in `systemd.preset(5)`, the first matching line wins,
and a preset file hides a file of the same name in a later directory.
Two points differ from what the manual page might suggest to an image
builder:

- A unit that no rule matches is enabled. An image that wants the opposite
  ships a `disable *` rule.
- Only units that have `WantedBy=` or `RequiredBy=` and no symlink already
  deciding them are considered.
- An `ignore` rule leaves the unit untouched at boot and under `picoctl preset`; `list-unit-files` shows `ignored` in the preset column.

### Service environment

Like systemd's system manager, pico-init starts services with a clean
environment instead of its own: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin`
and nothing else. What the kernel hands PID 1 (`HOME=/`, `TERM=linux` and
every unrecognised `name=value` boot-command-line word) does not reach
services; a unit that needs a variable sets it with `Environment=`. A unit
with `StandardInput=tty*` also receives `TERM`.

A unit with `User=` whose account exists in the passwd database gets `USER`,
`LOGNAME`, `HOME` and `SHELL` for that account (`SHELL` falls back to
`/bin/sh`). `Environment=` and `EnvironmentFile=` override all of them.

### Other differences

- `systemd-modules-load.service` runs `pico-modules-load`, which reads the
  same directories as systemd's program plus `/lib/modules-load.d`, and runs
  `modprobe -b` once per module name; see [MODULES_LOAD](MODULES_LOAD.md).
  `rd.modules_load=` is honoured on the real root as well as in an initrd;
  systemd ignores it outside the initrd. A module the kernel does not have
  fails the unit; systemd only warns about it.
  The unit carries systemd's `ConditionDirectoryNotEmpty=|` and
  `ConditionKernelCommandLine=|` lines but not `ConditionCapability=`, which
  is not implemented; the program also does nothing when there is nothing to
  load. A module named in `module_blacklist=` on the kernel command line that
  modprobe fails to load is not counted as failed. The name is compared with `-`
  and `_` alike; systemd compares the exact name and only on `-EPERM`. The unit has an
  `[Install]` section (`WantedBy=sysinit.target`) instead of systemd's static
  `sysinit.target.wants/` link, so it runs only when the preset enables it.
- An unknown escape such as `\q` in `Exec*=` or `Environment=` is kept as
  written; systemd refuses `Environment=` with one.
- A line in a unit file has no length limit; systemd refuses a line over
  1 MiB.
- There is no D-Bus. `BusName=` is recorded as dropped, and `Type=dbus`
  degrades as above.
- Only `Requires=`, `Wants=`, `Before=`, `After=` and `Conflicts=` are
  dependency directives. `Requisite=`, `BindsTo=`, `PartOf=`, `Upholds=`,
  `OnFailure=`, `OnSuccess=` and `PropagatesStopTo=` are recorded as dropped.
- `picoctl start A B` sends one job per unit. When one of them does not
  exist, the others are still started and one `Failed to start X: ...` line
  is printed per unit; `systemctl` enqueues the units as a single
  transaction, starts none of them and prints one `Failed to enqueue jobs:
  Unit X not found.` line. The exit status is 5 in both.
- `picoctl try-restart`, `condrestart` and `try-reload-or-restart` leave a
  unit that does not exist alone and exit 0; `systemctl` prints `Failed to
  try-restart X: Unit X not found.` and exits 5.

## .network files

netd reads `.network` files as `systemd-networkd` does; [NETD.md](NETD.md)
lists the keys. The root qdisc is where the two differ in a way a file
cannot show:

- netd replaces the kernel's `mq` root of a link with more than one tx queue
  by the qdisc it wrote to `net.core.default_qdisc`, with no section in the
  file. A `noqueue` root, as on Wi-Fi interfaces and bonds, is left alone.
  `systemd-networkd` leaves the root alone unless a section names a kind.
- Of the qdisc sections, netd reads `[FairQueueingControlledDelay]`,
  `[FairQueueing]` and `[CAKE]`, and in them only `Parent=root`; as in
  `systemd-networkd` a section needs at least one key. The tuning keys and
  `Handle=` are dropped, as are `[QDisc]` (`clsact` and `ingress`),
  the other kinds, classes and filters.
- When the file stops asking for a root qdisc, or the link stops matching,
  netd removes the root it installed and the kernel's default returns.
  `systemd-networkd` never sends `RTM_DELQDISC` and leaves the qdisc in place.
  A root whose handle is not the kernel default's 0 or the one netd got is
  left alone, where `systemd-networkd` replaces any root a section names.
- A refused `RTM_NEWQDISC`, such as a kernel without `sch_cake`, is a warning
  in netd and the link stays configured. `systemd-networkd` puts the link
  into the failed state.

`foo.network.d` drop-ins hide, sort and reset as unit drop-ins do (see
[Drop-in files](#drop-in-files)), but only the file's own `foo.network.d` is
read in each search directory, as in `systemd-networkd`: there is no
`network.d` and no dash-truncated name. The differences from
`systemd-networkd`:

- The search path is `/etc/systemd/network`, `/run/systemd/network` and
  `/usr/lib/systemd/network`; `/usr/local/lib/systemd/network` is not read.
- A drop-in that is a link to `/dev/null` or is empty hides the same name in
  a later directory and adds nothing. `systemd-networkd` hides the name too,
  but refuses to open a `/dev/null` drop-in and then does not load the
  `.network` file at all.
- A `.network` file that is itself a link to one of its drop-ins is read
  twice here; `systemd-networkd` reads it once, as a drop-in.
- A drop-in that cannot be read, such as an unreadable file (`EACCES`), costs
  that file with a warning; the `.network` file still loads.
  `systemd-networkd` fails to load the `.network` file at all when opening a
  listed drop-in fails for any reason but a missing file. An entry that
  cannot be resolved at all, such as a link loop, is dropped by networkd with
  a warning while listing, so it does not hide a drop-in of the same name in a
  later directory; netd lists names first, so there it does hide it.
- `netctl cat` prints the `.network` file without its drop-ins, where
  `networkctl cat` prints both. `netctl status` lists them.

Sending router advertisements (`IPv6SendRA=`) differs from
`systemd-networkd` in these ways:

- A link-local or multicast `Prefix=` drops its `[IPv6Prefix]` section with a
  warning; hosts ignore such a prefix.
- The same prefix twice: the later section wins. Overlapping prefixes of
  different lengths: the first wins. `systemd-networkd` decides both by hash
  order.
- At most 8 `[IPv6Prefix]` sections and 8 `[IPv6SendRA] DNS=` servers, with a
  warning past that. `systemd-networkd` has no limit.
- Without `[IPv6SendRA] DNS=` the IPv6 servers of `[Network] DNS=` are sent,
  and nothing beyond that: there is no `UplinkInterface=` and no fallback to
  an uplink's servers.
- A solicitation is answered with a multicast advertisement after up to
  0.5 s, at least 3 s after the previous one. `systemd-networkd` answers each
  at once by unicast.
- A reload that changes only the advertised content updates the running
  sender, and a removed prefix is sent with zero lifetimes in the next three
  advertisements. `systemd-networkd` stops the sender, sending router
  lifetime 0, starts it again, and does not withdraw prefixes.
- The forwarding sysctl netd wrote for `IPv6SendRA=` or `IPv6Forwarding=` is
  set back when the file stops asking for it. `systemd-networkd` leaves it.
- Time spans take the units listed in [NETD.md](NETD.md#ipv6sendra), not
  every spelling systemd accepts.
- No MTU option. `systemd-networkd` adds one only after the link MTU changes.

## See also

- [ARCHITECTURE.md](ARCHITECTURE.md) for the unit model and the job engine.
- [CGROUP_DELEGATION.md](CGROUP_DELEGATION.md) for `Delegate=` and
  `DelegateSubgroup=`.
- [DAEMON_SOCKET_ACTIVATION.md](DAEMON_SOCKET_ACTIVATION.md) for socket
  activation.
- [PRESET.md](PRESET.md) for preset handling.
- [../README.md](../README.md) for the overview.
