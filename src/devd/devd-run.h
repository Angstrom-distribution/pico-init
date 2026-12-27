/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * RUN+=: starting a tool on match, without ever waiting for it.
 *
 * devd is a single-threaded epoll loop, and `usb_modeswitch` against a modem
 * that is mid-reset can take seconds -- long enough for the kernel's uevent
 * socket buffer to overrun and for devd to miss the events the tool's own work
 * produces. So a RUN+= child is forked, recorded and left alone; it is reaped
 * when SIGCHLD arrives on the signalfd the loop already watches.
 *
 * A fork/exec in a signalfd daemon must do two things, both handled in the
 * child:
 *
 *  - Restore the signal mask. pico_signal_new() blocks SIGCHLD, SIGTERM and the
 *    rest process-wide so they can be read from a descriptor instead, and
 *    execve(2) preserves the mask across the exec. A helper started from here
 *    would otherwise inherit a process that cannot be interrupted or terminated
 *    in the ordinary way -- and would pass that on to anything it starts.
 *  - Give it a stdin. A tool that reads from a closed or inherited descriptor
 *    on a hotplug path is a hang with no console attached to notice it.
 *
 * The environment a child gets is the device's own properties (devd-match.c
 * builds it), which is how `usb_modeswitch` learns which device it was called
 * about beyond the argument the rule passed it.
 *
 * Commands are ordered per device, keyed by DEVPATH: a command starts only
 * after every earlier command for the same device has exited, which covers
 * both several RUN+= of one event and the commands of successive events, as
 * udev runs them. Commands for different devices run in parallel up to the
 * child cap. A command that has to wait for a slot or for its device is
 * queued, with its own copy of the command and the environment, and started
 * when a child exits. The queue is bounded; a command past the bound is
 * refused with a warning and counted, never dropped silently.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/*
 * Where a RUN+= program with a non-absolute path is looked up (udev's own
 * rule). usb-modeswitch's rules file calls its dispatcher
 * /usr/lib/udev/usb_modeswitch by the bare name.
 */
#define DEVD_RUN_HELPER_DIR "/usr/lib/udev"

/*
 * Caps. The concurrency one is a real policy and not just an array bound: a
 * card reader full of partitions could otherwise fork a helper per partition
 * faster than any of them finish, on a machine with 64MiB of RAM.
 */
#define DEVD_RUN_CHILDREN_MAX 16
#define DEVD_RUN_ARGV_MAX 16
#define DEVD_RUN_ARG_MAX 192
#define DEVD_RUN_NAME_MAX 96
#define DEVD_RUN_PATH_MAX 256

/*
 * Queue bounds. A coldplug asks for one modprobe per device with a modalias
 * (a few dozen on a handheld, a few hundred on a PC) plus the RUN+= of the
 * coldplug rule walks; 1024 commands covers that with room for a resync
 * re-walk. A modprobe costs about 300 bytes queued, a RUN+= with a device's
 * environment one to two KiB; the byte cap keeps the worst case at 512 KiB.
 */
#define DEVD_RUN_QUEUE_MAX 1024
#define DEVD_RUN_QUEUE_BYTES_MAX (512u * 1024u)

/*
 * How long after a failed fork(2) the loop tries the queue again. A child's
 * exit also brings a retry, but the children still running may never exit.
 */
#define DEVD_RUN_RETRY_MSEC 250

typedef struct DevdRunLane DevdRunLane;

typedef struct DevdRunChild {
        pid_t pid;
        DevdRunLane *lane;            /* borrowed: a lane is not freed while it has a child */
        char name[DEVD_RUN_NAME_MAX]; /* argv[0]'s basename, for the exit line */
} DevdRunChild;

typedef struct DevdRun {
        DevdRunChild children[DEVD_RUN_CHILDREN_MAX];
        size_t n_children;

        /* One lane per device with a command queued or running, in the
         * order the devices first asked. Owned, with their queued commands. */
        DevdRunLane *lanes;
        size_t n_queued;
        size_t queued_bytes;

        char helper_dir[DEVD_RUN_PATH_MAX];

        unsigned n_started;
        unsigned n_reaped;
        unsigned n_failed;       /* exited non-zero or on a signal */
        unsigned n_dropped;      /* refused at submit, or queued and never started */
        unsigned n_dropped_full; /* refused since a command last left the queue, for one summary line */
        bool retry;              /* a command stays queued because fork(2) failed */
} DevdRun;

/* Zero the table and point the helper directory at DEVD_RUN_HELPER_DIR. */
void devd_run_init(DevdRun *r);

/* Free every queued command, logging how many will never start. Running
 * children are left alone; see devd_free(). */
void devd_run_done(DevdRun *r);

/* Point it somewhere else -- what lets a test run a helper it wrote itself
 * rather than whatever the host has in /usr/lib/udev. 0 or -errno. */
int devd_run_set_helper_dir(DevdRun *r, const char *dir);

/*
 * Split a RUN+= value into argv the way udev does: whitespace-separated, with
 * single and double quotes grouping and then removed. `usb_modeswitch '/%k'` is
 * two arguments, and the quotes are not part of the second one.
 *
 * Returns the argument count, or -EINVAL on an unterminated quote or an
 * argument that does not fit.
 */
int devd_run_split(const char *cmd, char argv[][DEVD_RUN_ARG_MAX], size_t max);

/*
 * Start `cmd` for the device `devpath`, with `env` (NULL-terminated, may be
 * NULL for an empty one) as the child's whole environment. It starts at once
 * when a child slot is free and no earlier command for `devpath` is queued or
 * running; otherwise a copy is queued and started from devd_run_reap(). A NULL
 * `devpath` orders the command after nothing.
 *
 * 0 when started or queued; -EINVAL for a command that does not split;
 * -ENOBUFS when the queue is full; -E2BIG for a command and environment larger
 * than the whole queue; -ENOMEM; or -errno from fork(2) with no child running.
 * Every refusal but -EINVAL is logged. Never waits, never blocks on a child.
 */
int devd_run_submit(DevdRun *r, const char *devpath, const char *cmd, char * const *env);

/*
 * Reap everything that has exited, logging any that failed, then start what
 * the freed slots and devices allow. Returns the number reaped. Called from
 * the SIGCHLD path of the loop's signal dispatch -- and safe to call at any
 * other time, which is what lets a test drive it without a signalfd.
 */
int devd_run_reap(DevdRun *r);

/* Children still running plus commands still queued: what settle waits for. */
size_t devd_run_pending(const DevdRun *r);

/* Commands queued and not started yet. */
size_t devd_run_queued(const DevdRun *r);

/* True when the last attempt to start a queued command failed in fork(2) and
 * the caller should call devd_run_reap() again after DEVD_RUN_RETRY_MSEC. */
bool devd_run_retry_wanted(const DevdRun *r);
