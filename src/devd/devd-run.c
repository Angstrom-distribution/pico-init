/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * The RUN+= child and its queue. devd-run.h has why nothing here ever waits,
 * the two things a fork/exec out of a signalfd daemon must undo before
 * exec'ing, and the ordering the queue keeps.
 *
 * Commands are kept per device in lanes rather than in one list, so finding
 * the next command that may start costs one step per device instead of a
 * scan of everything queued ahead of it.
 */

#include "devd-run.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../util.h"

/* A queued command. One allocation: the struct, the env pointers, then the
 * strings they and `cmd` point at. */
typedef struct DevdRunJob {
        struct DevdRunJob *next;
        size_t size;   /* the whole allocation, for queued_bytes */
        char *cmd;     /* into this allocation */
        bool have_env; /* false: the submitter passed NULL */
        char *env[];   /* NULL-terminated, into this allocation */
} DevdRunJob;

struct DevdRunLane {
        struct DevdRunLane *next;
        DevdRunJob *head, *tail; /* owned, oldest first */
        uint32_t hash;
        bool anonymous; /* NULL devpath: matches no other submission */
        bool running;   /* a child of this lane has not been reaped */
        char devpath[];
};

void devd_run_init(DevdRun *r) {
        if (!r)
                return;

        memset(r, 0, sizeof(*r));
        (void) snprintf(r->helper_dir, sizeof(r->helper_dir), "%s", DEVD_RUN_HELPER_DIR);
}

int devd_run_set_helper_dir(DevdRun *r, const char *dir) {
        if (!r || !dir)
                return -EINVAL;

        if ((size_t) snprintf(r->helper_dir, sizeof(r->helper_dir), "%s", dir) >= sizeof(r->helper_dir))
                return -ENAMETOOLONG;

        return 0;
}

size_t devd_run_pending(const DevdRun *r) {
        return r ? r->n_children + r->n_queued : 0;
}

size_t devd_run_queued(const DevdRun *r) {
        return r ? r->n_queued : 0;
}

bool devd_run_retry_wanted(const DevdRun *r) {
        return r && r->retry && r->n_queued > 0;
}

int devd_run_split(const char *cmd, char argv[][DEVD_RUN_ARG_MAX], size_t max) {
        const char *p = cmd;
        size_t n = 0;

        if (!cmd || !argv || max == 0)
                return -EINVAL;

        while (*p) {
                char quote = '\0';
                size_t len = 0;

                while (*p == ' ' || *p == '\t')
                        p++;

                if (*p == '\0')
                        break;

                if (n >= max)
                        return -EINVAL;

                for (; *p; p++) {
                        if (quote != '\0') {
                                if (*p == quote) {
                                        quote = '\0';
                                        continue;
                                }
                        } else if (*p == '\'' || *p == '"') {
                                quote = *p;
                                continue;
                        } else if (*p == ' ' || *p == '\t')
                                break;

                        if (len + 1 >= DEVD_RUN_ARG_MAX)
                                return -EINVAL;

                        argv[n][len++] = *p;
                }

                if (quote != '\0')
                        return -EINVAL;

                argv[n][len] = '\0';
                n++;
        }

        return (int) n;
}

static void child_record(DevdRun *r, DevdRunLane *lane, pid_t pid, const char *path) {
        const char *slash = strrchr(path, '/');
        const char *base = slash ? slash + 1 : path;
        DevdRunChild *c = &r->children[r->n_children++];
        size_t len = strlen(base);

        /* Clamped, not checked: this name is only printed on the exit line,
         * so truncation costs a vaguer log record and nothing else. A memcpy
         * rather than an ignored snprintf() to keep -Wformat-truncation, which
         * only runs with optimisation, quiet. */
        if (len >= sizeof(c->name))
                len = sizeof(c->name) - 1;

        c->pid = pid;
        c->lane = lane;
        memcpy(c->name, base, len);
        c->name[len] = '\0';
}

/* Fork and exec one command for `lane`. The caller has made sure a slot is
 * free. Returns the pid or -errno. */
static int run_fork(DevdRun *r, DevdRunLane *lane, const char *cmd, char * const *env) {
        static char * const empty_env[] = { NULL };

        char args[DEVD_RUN_ARGV_MAX][DEVD_RUN_ARG_MAX];
        char *argv[DEVD_RUN_ARGV_MAX + 1];
        char path[DEVD_RUN_PATH_MAX + DEVD_RUN_ARG_MAX + 2];
        sigset_t empty;
        pid_t pid;
        int n;

        n = devd_run_split(cmd, args, DEVD_RUN_ARGV_MAX);
        if (n < 0)
                return n;

        if (n == 0)
                return -EINVAL;

        /* udev's own rule: a program named without a leading slash lives in the
         * helper directory, which is where this image's usb_modeswitch
         * dispatcher really is. */
        if (args[0][0] == '/')
                (void) snprintf(path, sizeof(path), "%s", args[0]);
        else
                (void) snprintf(path, sizeof(path), "%s/%s", r->helper_dir, args[0]);

        for (int i = 0; i < n; i++)
                argv[i] = args[i];

        argv[n] = NULL;

        pid = fork();
        if (pid < 0)
                return -errno;

        if (pid == 0) {
                int fd;

                /* See devd-run.h: execve preserves the signal mask, and this
                 * daemon's mask has SIGTERM in it. */
                sigemptyset(&empty);
                (void) sigprocmask(SIG_SETMASK, &empty, NULL);

                fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                        (void) dup2(fd, STDIN_FILENO);
                        (void) close(fd);
                }

                (void) execve(path, argv, env ? env : empty_env);

                /* Deliberately not pico_log(): the sink may be /dev/kmsg, and
                 * this is a failed exec in a forked child, not the daemon. 127
                 * is the shell's own "not found", which is what the parent's
                 * exit line will report. */
                _exit(127);
        }

        child_record(r, lane, pid, path);
        lane->running = true;
        r->n_started++;

        pico_log(PICO_LOG_DEBUG, "devd: started %s as pid %d", path, (int) pid);
        return (int) pid;
}

/* FNV-1a: compared before the string, so the lane lookup is one integer
 * compare per device in the common case. */
static uint32_t devpath_hash(const char *s) {
        uint32_t h = 2166136261u;

        for (; *s; s++) {
                h ^= (unsigned char) *s;
                h *= 16777619u;
        }

        return h;
}

static DevdRunLane *lane_find(DevdRun *r, const char *devpath, uint32_t hash) {
        for (DevdRunLane *l = r->lanes; l; l = l->next)
                if (!l->anonymous && l->hash == hash && strcmp(l->devpath, devpath) == 0)
                        return l;

        return NULL;
}

/* Append a new lane, so lanes start in the order their devices first asked. */
static DevdRunLane *lane_new(DevdRun *r, const char *devpath, uint32_t hash) {
        size_t len = devpath ? strlen(devpath) : 0;
        DevdRunLane *l, **tail;

        l = calloc(1, sizeof(*l) + len + 1);
        if (!l)
                return NULL;

        l->hash = hash;
        l->anonymous = !devpath;
        if (devpath)
                memcpy(l->devpath, devpath, len + 1);

        for (tail = &r->lanes; *tail; tail = &(*tail)->next)
                ;

        *tail = l;
        return l;
}

/* Unlink and free `l`, which has no child and no command. `prev` is the lane
 * before it, or NULL to look it up. */
static void lane_free(DevdRun *r, DevdRunLane *l, DevdRunLane *prev) {
        if (!prev && r->lanes != l)
                for (prev = r->lanes; prev && prev->next != l; prev = prev->next)
                        ;

        if (prev)
                prev->next = l->next;
        else
                r->lanes = l->next;

        free(l);
}

/* Copy `cmd` and `env` into one allocation. NULL with *err set on failure. */
static DevdRunJob *job_new(const char *cmd, char * const *env, int *err) {
        size_t n_env = 0, strings, size;
        DevdRunJob *j;
        char *p;

        strings = strlen(cmd) + 1;
        if (strings > DEVD_RUN_QUEUE_BYTES_MAX) {
                *err = -E2BIG;
                return NULL;
        }

        /* Checked on every step, so the sum cannot wrap before it is
         * rejected. */
        for (; env && env[n_env]; n_env++) {
                strings += strlen(env[n_env]) + 1;
                if (strings > DEVD_RUN_QUEUE_BYTES_MAX) {
                        *err = -E2BIG;
                        return NULL;
                }
        }

        size = sizeof(*j) + (n_env + 1) * sizeof(char *) + strings;
        if (size > DEVD_RUN_QUEUE_BYTES_MAX) {
                *err = -E2BIG;
                return NULL;
        }

        j = malloc(size);
        if (!j) {
                *err = -ENOMEM;
                return NULL;
        }

        j->next = NULL;
        j->size = size;
        j->have_env = env != NULL;

        p = (char *) &j->env[n_env + 1];

        for (size_t i = 0; i < n_env; i++) {
                size_t len = strlen(env[i]) + 1;

                memcpy(p, env[i], len);
                j->env[i] = p;
                p += len;
        }

        j->env[n_env] = NULL;
        memcpy(p, cmd, strlen(cmd) + 1);
        j->cmd = p;

        return j;
}

static DevdRunJob *lane_pop(DevdRun *r, DevdRunLane *l) {
        DevdRunJob *j = l->head;

        l->head = j->next;
        if (!l->head)
                l->tail = NULL;

        r->n_queued--;
        r->queued_bytes -= j->size;
        return j;
}

/* waitpid() everything that has exited. Lanes are only marked idle here, never
 * freed, so this is safe in the middle of run_dispatch()'s walk. */
static int reap_children(DevdRun *r) {
        int reaped = 0;

        for (;;) {
                char name[DEVD_RUN_NAME_MAX];
                int status;
                pid_t pid;
                size_t i;

                pid = waitpid(-1, &status, WNOHANG);
                if (pid <= 0)
                        break;

                (void) snprintf(name, sizeof(name), "%s", "a child");

                for (i = 0; i < r->n_children; i++)
                        if (r->children[i].pid == pid) {
                                (void) snprintf(name, sizeof(name), "%s", r->children[i].name);
                                if (r->children[i].lane)
                                        r->children[i].lane->running = false;
                                memmove(&r->children[i],
                                        &r->children[i + 1],
                                        (r->n_children - i - 1) * sizeof(r->children[0]));
                                r->n_children--;
                                break;
                        }

                r->n_reaped++;
                reaped++;

                if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                        pico_log(PICO_LOG_DEBUG, "devd: %s (pid %d) finished", name, (int) pid);
                        continue;
                }

                r->n_failed++;

                if (WIFSIGNALED(status))
                        pico_log(PICO_LOG_WARNING,
                                 "devd: %s (pid %d) killed by signal %d",
                                 name,
                                 (int) pid,
                                 WTERMSIG(status));
                else
                        pico_log(PICO_LOG_WARNING,
                                 "devd: %s (pid %d) exited with %d",
                                 name,
                                 (int) pid,
                                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        }

        return reaped;
}

/* A full table that is only full of already-exited children is not full, and
 * finding that out costs one non-blocking syscall. */
static bool slot_free(DevdRun *r) {
        if (r->n_children < DEVD_RUN_CHILDREN_MAX)
                return true;

        (void) reap_children(r);
        return r->n_children < DEVD_RUN_CHILDREN_MAX;
}

/*
 * Start the oldest command of every idle lane while slots are free, and free
 * lanes with nothing left to do. At most DEVD_RUN_CHILDREN_MAX forks.
 */
static void run_dispatch(DevdRun *r) {
        DevdRunLane *prev = NULL, *l = r->lanes;
        bool dequeued = false;

        r->retry = false;

        while (l) {
                DevdRunLane *next = l->next;

                if (!l->running && l->head) {
                        DevdRunJob *j;
                        int k;

                        if (!slot_free(r))
                                break;

                        k = run_fork(r, l, l->head->cmd, l->head->have_env ? l->head->env : NULL);

                        /* Kept while a child runs, retried on its exit or
                         * on the caller's timer; with none, settle would
                         * wait on this command for good. */
                        if (k < 0 && r->n_children > 0) {
                                pico_log(PICO_LOG_DEBUG,
                                         "devd: cannot start %s yet: %s",
                                         l->head->cmd,
                                         strerror(-k));
                                r->retry = true;
                                break;
                        }

                        j = lane_pop(r, l);
                        dequeued = true;
                        if (k < 0) {
                                r->n_dropped++;
                                pico_log(PICO_LOG_WARNING, "devd: cannot start %s: %s", j->cmd, strerror(-k));
                        }

                        free(j);
                }

                if (!l->running && !l->head)
                        lane_free(r, l, prev);
                else
                        prev = l;

                l = next;
        }

        /* A command leaving the queue is what makes room. The count alone
         * says nothing at the byte bound, where every refused submit would
         * otherwise log twice. */
        if (r->n_dropped_full > 0 && dequeued) {
                pico_log(PICO_LOG_WARNING,
                         "devd: %u RUN+= command(s) refused while the queue was full",
                         r->n_dropped_full);
                r->n_dropped_full = 0;
        }
}

int devd_run_submit(DevdRun *r, const char *devpath, const char *cmd, char * const *env) {
        char args[DEVD_RUN_ARGV_MAX][DEVD_RUN_ARG_MAX];
        uint32_t hash;
        DevdRunLane *l;
        DevdRunJob *j;
        int n, k, err = 0;

        if (!r || !cmd)
                return -EINVAL;

        /* Checked here, so a command is refused while its submitter can still
         * say for which device, rather than later from the queue. */
        n = devd_run_split(cmd, args, DEVD_RUN_ARGV_MAX);
        if (n < 0)
                return n;

        if (n == 0)
                return -EINVAL;

        /* Older commands get the free slots first. */
        if (r->n_queued > 0)
                run_dispatch(r);

        hash = devpath ? devpath_hash(devpath) : 0;
        l = devpath ? lane_find(r, devpath, hash) : NULL;

        if (!l || (!l->running && !l->head)) {
                if (slot_free(r)) {
                        bool fresh = !l;

                        if (fresh) {
                                l = lane_new(r, devpath, hash);
                                if (!l)
                                        return -ENOMEM;
                        }

                        k = run_fork(r, l, cmd, env);
                        if (k >= 0)
                                return 0;

                        /* Queued and retried while a child runs; with none,
                         * nothing would retry it. */
                        if (r->n_children == 0) {
                                pico_log(PICO_LOG_WARNING, "devd: cannot start %s: %s", args[0], strerror(-k));
                                if (fresh)
                                        lane_free(r, l, NULL);
                                return k;
                        }

                        r->retry = true;
                }
        }

        if (r->n_queued >= DEVD_RUN_QUEUE_MAX) {
                err = -ENOBUFS;
                goto refuse;
        }

        j = job_new(cmd, env, &err);
        if (!j)
                goto refuse;

        if (r->queued_bytes + j->size > DEVD_RUN_QUEUE_BYTES_MAX) {
                free(j);
                err = -ENOBUFS;
                goto refuse;
        }

        if (!l) {
                l = lane_new(r, devpath, hash);
                if (!l) {
                        free(j);
                        err = -ENOMEM;
                        goto refuse;
                }
        }

        if (l->tail)
                l->tail->next = j;
        else
                l->head = j;
        l->tail = j;

        r->n_queued++;
        r->queued_bytes += j->size;

        pico_log(PICO_LOG_DEBUG, "devd: queued %s (%zu waiting)", args[0], r->n_queued);
        return 0;

refuse:
        r->n_dropped++;

        if (err != -ENOBUFS) {
                pico_log(PICO_LOG_WARNING,
                         "devd: cannot queue %s for %s: %s",
                         args[0],
                         devpath ? devpath : "a device",
                         strerror(-err));
                return err;
        }

        /* One line per episode, not per command: a resync re-walk at the
         * bound would otherwise put hundreds of them on a serial console. */
        if (r->n_dropped_full++ == 0)
                pico_log(PICO_LOG_WARNING,
                         "devd: RUN+= queue full (%zu commands, %zu bytes), not starting %s for %s",
                         r->n_queued,
                         r->queued_bytes,
                         args[0],
                         devpath ? devpath : "a device");
        return err;
}

int devd_run_reap(DevdRun *r) {
        int reaped;

        if (!r)
                return 0;

        reaped = reap_children(r);
        run_dispatch(r);
        return reaped;
}

void devd_run_done(DevdRun *r) {
        DevdRunLane *l;

        if (!r)
                return;

        if (r->n_queued > 0)
                pico_log(PICO_LOG_WARNING, "devd: exiting with %zu RUN+= command(s) not started", r->n_queued);

        r->n_dropped += (unsigned) r->n_queued;

        while ((l = r->lanes)) {
                r->lanes = l->next;

                while (l->head) {
                        DevdRunJob *j = l->head;

                        l->head = j->next;
                        free(j);
                }

                free(l);
        }

        for (size_t i = 0; i < r->n_children; i++)
                r->children[i].lane = NULL;

        r->n_queued = 0;
        r->queued_bytes = 0;
}
