/* SPDX-FileCopyrightText: 2026 Koen Kooi */
/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * RUN+=, run for real.
 *
 * The end-to-end case below goes through every piece of the rule engine in the order a
 * hotplugged modem would: a rules file is parsed, matched against a device,
 * `%k` is substituted into the command, the device's properties are turned into
 * an environment, a child is forked, and the child is reaped when it exits --
 * with the fork and the reap separated by the test doing something else, which
 * is the property that matters. A synchronous system() would pass a test that
 * only checked the file appeared; nothing but really forking and really
 * waiting later proves the listener is not blocked in the meantime.
 *
 * The helper is a shell script written by the test rather than a real tool: it
 * records its argv[1] and one inherited environment variable, which is exactly
 * what `usb_modeswitch '/%k'` consumes and no more.
 *
 * The queue cases fill the child table with slow children and check that what
 * is submitted past it all runs, each device's commands one after another in
 * submission order, from copies the submitter was free to overwrite.
 */

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../test-util.h"
#include "../util.h"
#include "devd-match.h"
#include "devd-rules.h"
#include "devd-run.h"

#define USB_DEV "/devices/platform/soc/usb1/1-1"

/* The unprivileged user the fork-failure case drops to when run as root. */
#define NOBODY_ID 65534

static bool skipped;

static void write_script(const char *dir, const char *name, const char *body) {
        char path[PATH_MAX];

        ASSERT_EQ_INT(test_write_file(dir, name, body), 0);
        ASSERT_TRUE((size_t) snprintf(path, sizeof(path), "%s/%s", dir, name) < sizeof(path));
        ASSERT_EQ_INT(chmod(path, 0755), 0);
}

/* Reap until nothing is left, or until the patience runs out. Milliseconds,
 * because a shell script starting and exiting is a handful of them. */
static void drain(DevdRun *r, unsigned max_ms) {
        for (unsigned i = 0; i < max_ms && devd_run_pending(r) > 0; i++) {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };

                (void) devd_run_reap(r);
                (void) nanosleep(&ts, NULL);
        }

        (void) devd_run_reap(r);
}

static char *read_all(const char *path) {
        static char buf[512];
        FILE *f = fopen(path, "re");
        size_t n;

        if (!f)
                return NULL;

        n = fread(buf, 1, sizeof(buf) - 1, f);
        buf[n] = '\0';
        (void) fclose(f);

        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
                buf[--n] = '\0';

        return buf;
}

static void test_split(void) {
        char argv[DEVD_RUN_ARGV_MAX][DEVD_RUN_ARG_MAX];

        /* The shape usb-modeswitch's rules use, after substitution. The
         * quotes group and are then gone -- the tool is handed /1-1, not
         * '/1-1'. */
        ASSERT_EQ_INT(devd_run_split("usb_modeswitch '/1-1'", argv, DEVD_RUN_ARGV_MAX), 2);
        ASSERT_STREQ(argv[0], "usb_modeswitch");
        ASSERT_STREQ(argv[1], "/1-1");

        ASSERT_EQ_INT(devd_run_split("  tool   a\tb  ", argv, DEVD_RUN_ARGV_MAX), 3);
        ASSERT_STREQ(argv[0], "tool");
        ASSERT_STREQ(argv[2], "b");

        ASSERT_EQ_INT(devd_run_split("tool \"one arg\" two", argv, DEVD_RUN_ARGV_MAX), 3);
        ASSERT_STREQ(argv[1], "one arg");

        /* An unterminated quote is a command devd cannot know the shape of, and
         * guessing at it would mean running something nobody wrote. */
        ASSERT_EQ_INT(devd_run_split("tool 'unterminated", argv, DEVD_RUN_ARGV_MAX), -EINVAL);
        ASSERT_EQ_INT(devd_run_split("", argv, DEVD_RUN_ARGV_MAX), 0);
}

/*
 * The whole path: rules text -> match -> substitution -> environment -> fork ->
 * reap. The helper is found by its bare name through the helper directory,
 * which is how the shipped rules file reaches /usr/lib/udev/usb_modeswitch.
 */
static void test_run_end_to_end(void) {
        static const char text[] = "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"mark.sh '/%k'\"\n";

        char *root = test_tmpdir_new(), out[PATH_MAX], prop[PATH_MAX + 16];
        DevdRuleDevice *d;
        DevdRuleResult res;
        DevdRuleSet *rs = NULL;
        DevdRun run;
        char **env = NULL;

        ASSERT_TRUE(root != NULL);

        write_script(root,
                     "mark.sh",
                     "#!/bin/sh\n"
                     "printf '%s|%s|%s' \"$1\" \"$DEVPATH\" \"$PICO_TEST_TAG\" > \"$PICO_TEST_OUT\"\n");

        ASSERT_TRUE((size_t) snprintf(out, sizeof(out), "%s/marker", root) < sizeof(out));

        ASSERT_EQ_INT(devd_ruleset_new(&rs), 0);
        ASSERT_EQ_INT(devd_ruleset_load_string(rs, text, "run.rules"), 1);

        d = calloc(1, sizeof(*d));
        ASSERT_TRUE(d != NULL);
        d->sys_root = "/sys";
        d->dev_root = "/dev";
        (void) snprintf(d->devpath, sizeof(d->devpath), "%s", USB_DEV);
        (void) snprintf(d->kernel, sizeof(d->kernel), "1-1");
        (void) snprintf(d->subsystem, sizeof(d->subsystem), "usb");
        (void) snprintf(d->action, sizeof(d->action), "add");

        ASSERT_EQ_INT(devd_rule_device_set_property(d, "DEVPATH", USB_DEV, false), 0);
        ASSERT_EQ_INT(devd_rule_device_set_property(d, "PICO_TEST_TAG", "exported", false), 0);
        ASSERT_EQ_INT(devd_rule_device_set_property(d, ".PICO_PRIVATE", "hidden", false), 0);

        ASSERT_TRUE((size_t) snprintf(prop, sizeof(prop), "%s", out) < sizeof(prop));
        ASSERT_EQ_INT(devd_rule_device_set_property(d, "PICO_TEST_OUT", prop, false), 0);

        ASSERT_EQ_INT(devd_rules_apply(rs, d, &res), 0);
        ASSERT_EQ_INT(res.n_runs, 1);
        ASSERT_STREQ(res.runs[0], "mark.sh '/1-1'");

        ASSERT_EQ_INT(devd_rules_environment(d, &env), 0);

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        ASSERT_EQ_INT(devd_run_submit(&run, USB_DEV, res.runs[0], env), 0);

        /* Still running, and devd is not waiting for it: that is the point. */
        ASSERT_EQ_INT(devd_run_pending(&run), 1);
        ASSERT_EQ_INT(run.n_started, 1);
        ASSERT_EQ_INT(run.n_reaped, 0);

        drain(&run, 5000);

        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_reaped, 1);
        ASSERT_EQ_INT(run.n_failed, 0);

        /* argv[1] came from %k with the quotes stripped; DEVPATH came from the
         * device's own properties. */
        ASSERT_STREQ(read_all(out), "/1-1|" USB_DEV "|exported");

        devd_run_done(&run);
        pico_strv_free(env);
        free(d);
        devd_ruleset_free(rs);
        test_rm_rf(root);
        free(root);
}

static void test_absolute_path_and_failure(void) {
        char *root = test_tmpdir_new(), abs[PATH_MAX], cmd[PATH_MAX + 8];
        DevdRun run;

        ASSERT_TRUE(root != NULL);

        write_script(root, "fail.sh", "#!/bin/sh\nexit 3\n");
        ASSERT_TRUE((size_t) snprintf(abs, sizeof(abs), "%s/fail.sh", root) < sizeof(abs));
        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "%s", abs) < sizeof(cmd));

        devd_run_init(&run);

        /* An absolute path is used as it stands -- the helper directory is
         * still the default and is not consulted. */
        ASSERT_EQ_INT(devd_run_submit(&run, NULL, cmd, NULL), 0);
        drain(&run, 5000);
        ASSERT_EQ_INT(run.n_reaped, 1);
        ASSERT_EQ_INT(run.n_failed, 1);

        /* A rule naming a tool this image does not have is a failed exec in the
         * child, not a failed fork in the daemon: devd hears about it as an
         * ordinary non-zero exit and carries on. */
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);
        ASSERT_EQ_INT(devd_run_submit(&run, NULL, "there-is-no-such-tool", NULL), 0);
        drain(&run, 5000);
        ASSERT_EQ_INT(run.n_reaped, 2);
        ASSERT_EQ_INT(run.n_failed, 2);

        /* A command that does not split is refused at submit, not queued. */
        ASSERT_EQ_INT(devd_run_submit(&run, NULL, "tool 'unterminated", NULL), -EINVAL);
        ASSERT_EQ_INT(devd_run_submit(&run, NULL, "   ", NULL), -EINVAL);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);

        devd_run_done(&run);

        test_rm_rf(root);
        free(root);
}

/* A distinct DEVPATH per call, for commands that must not wait on each other. */
static const char *devpath_n(char *buf, size_t size, const char *stem, int n) {
        ASSERT_TRUE((size_t) snprintf(buf, size, "/devices/test/%s%d", stem, n) < size);
        return buf;
}

/* Fill every child slot with a child that sleeps `seconds`, one per device. */
static void fill_slots(DevdRun *run, int seconds) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        char cmd[32], dev[64];

        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "slow.sh %d", seconds) < sizeof(cmd));

        for (int i = 0; i < DEVD_RUN_CHILDREN_MAX; i++)
                ASSERT_EQ_INT(devd_run_submit(run, devpath_n(dev, sizeof(dev), "slow", i), cmd, env), 0);

        ASSERT_EQ_INT(run->n_children, DEVD_RUN_CHILDREN_MAX);
        ASSERT_EQ_INT(devd_run_queued(run), 0);
}

static void write_helpers(const char *root) {
        write_script(root, "slow.sh", "#!/bin/sh\nsleep \"$1\"\n");

        /* rec.sh FILE TAG [SECONDS]: append TAG to FILE, after sleeping. */
        write_script(root, "rec.sh", "#!/bin/sh\n[ -n \"$3\" ] && sleep \"$3\"\necho \"$2\" >> \"$1\"\n");
}

/*
 * The cap is still a policy -- a card reader full of partitions must not fork
 * a helper per partition faster than any of them finish -- but a command past
 * it now waits instead of being lost.
 */
static void test_concurrency_cap(void) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        char *root = test_tmpdir_new(), out[PATH_MAX], cmd[PATH_MAX + 32];
        DevdRun run;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);
        ASSERT_TRUE((size_t) snprintf(out, sizeof(out), "%s/late", root) < sizeof(out));

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        fill_slots(&run, 1);

        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "rec.sh %s ran", out) < sizeof(cmd));
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/late", cmd, env), 0);
        ASSERT_EQ_INT(run.n_children, DEVD_RUN_CHILDREN_MAX);
        ASSERT_EQ_INT(devd_run_queued(&run), 1);
        ASSERT_EQ_INT(devd_run_pending(&run), DEVD_RUN_CHILDREN_MAX + 1);

        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_started, DEVD_RUN_CHILDREN_MAX + 1);
        ASSERT_EQ_INT(run.n_reaped, DEVD_RUN_CHILDREN_MAX + 1);
        ASSERT_EQ_INT(run.n_dropped, 0);
        ASSERT_STREQ(read_all(out), "ran");

        devd_run_done(&run);
        test_rm_rf(root);
        free(root);
}

/*
 * More than DEVD_RUN_CHILDREN_MAX commands past a full table, interleaved over
 * three devices the way a coldplug walk interleaves them: every one runs, and
 * each device's run in the order submitted. The commands of one device do not
 * overlap, so the order in its file is the order they ran in, not only the
 * order they were forked in.
 */
#define QUEUE_DEVICES 3
#define QUEUE_PER_DEVICE 8

static void test_queue_past_cap_in_order(void) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        char *root = test_tmpdir_new(), out[QUEUE_DEVICES][PATH_MAX], cmd[PATH_MAX + 32], dev[64];
        char want[128];
        size_t len = 0;
        DevdRun run;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);

        for (int d = 0; d < QUEUE_DEVICES; d++)
                ASSERT_TRUE((size_t) snprintf(out[d], sizeof(out[d]), "%s/dev%d", root, d) < sizeof(out[d]));

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        fill_slots(&run, 1);

        for (int i = 0; i < QUEUE_PER_DEVICE; i++)
                for (int d = 0; d < QUEUE_DEVICES; d++) {
                        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "rec.sh %s %d", out[d], i) <
                                    sizeof(cmd));
                        ASSERT_EQ_INT(devd_run_submit(&run, devpath_n(dev, sizeof(dev), "q", d), cmd, env), 0);
                }

        ASSERT_EQ_INT(devd_run_queued(&run), QUEUE_DEVICES * QUEUE_PER_DEVICE);
        ASSERT_EQ_INT(devd_run_pending(&run), DEVD_RUN_CHILDREN_MAX + QUEUE_DEVICES * QUEUE_PER_DEVICE);

        drain(&run, 20000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_started, DEVD_RUN_CHILDREN_MAX + QUEUE_DEVICES * QUEUE_PER_DEVICE);
        ASSERT_EQ_INT(run.n_reaped, DEVD_RUN_CHILDREN_MAX + QUEUE_DEVICES * QUEUE_PER_DEVICE);
        ASSERT_EQ_INT(run.n_failed, 0);
        ASSERT_EQ_INT(run.n_dropped, 0);

        for (int i = 0; i < QUEUE_PER_DEVICE; i++)
                len += (size_t) snprintf(want + len, sizeof(want) - len, i ? "\n%d" : "%d", i);

        for (int d = 0; d < QUEUE_DEVICES; d++)
                ASSERT_STREQ(read_all(out[d]), want);

        devd_run_done(&run);
        test_rm_rf(root);
        free(root);
}

/*
 * Order per device with free slots: the second command of a device waits for
 * the first to exit even though it would start at once for any other device,
 * which is what keeps a remove's RUN+= behind its add's and the second RUN+=
 * of one event behind the first.
 */
static void test_order_per_device(void) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        char *root = test_tmpdir_new(), out[PATH_MAX], other[PATH_MAX], cmd[PATH_MAX + 32];
        DevdRun run;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);
        ASSERT_TRUE((size_t) snprintf(out, sizeof(out), "%s/order", root) < sizeof(out));
        ASSERT_TRUE((size_t) snprintf(other, sizeof(other), "%s/other", root) < sizeof(other));

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "rec.sh %s first 1", out) < sizeof(cmd));
        ASSERT_EQ_INT(devd_run_submit(&run, USB_DEV, cmd, env), 0);
        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "rec.sh %s second", out) < sizeof(cmd));
        ASSERT_EQ_INT(devd_run_submit(&run, USB_DEV, cmd, env), 0);

        /* Another device is not held up by it. */
        ASSERT_TRUE((size_t) snprintf(cmd, sizeof(cmd), "rec.sh %s other", other) < sizeof(cmd));
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/other", cmd, env), 0);

        ASSERT_EQ_INT(run.n_children, 2);
        ASSERT_EQ_INT(devd_run_queued(&run), 1);

        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_failed, 0);
        ASSERT_STREQ(read_all(out), "first\nsecond");
        ASSERT_STREQ(read_all(other), "other");

        devd_run_done(&run);
        test_rm_rf(root);
        free(root);
}

/* A queued command runs from devd's copy: the submitter's command buffer and
 * environment (devd_rules_react() frees its own straight away) can change. */
static void test_queue_owns_copies(void) {
        char *root = test_tmpdir_new(), out[PATH_MAX], cmd[PATH_MAX + 32], tag[32], outvar[PATH_MAX + 16];
        char *env[] = { tag, outvar, NULL };
        DevdRun run;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);
        write_script(root,
                     "tag.sh",
                     "#!/bin/sh\nprintf '%s|%s' \"$1\" \"$PICO_TEST_TAG\" > \"$PICO_TEST_OUT\"\n");
        ASSERT_TRUE((size_t) snprintf(out, sizeof(out), "%s/tag", root) < sizeof(out));
        ASSERT_TRUE((size_t) snprintf(outvar, sizeof(outvar), "PICO_TEST_OUT=%s", out) < sizeof(outvar));

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        fill_slots(&run, 1);

        (void) snprintf(tag, sizeof(tag), "PICO_TEST_TAG=queued");
        (void) snprintf(cmd, sizeof(cmd), "tag.sh original");
        ASSERT_EQ_INT(devd_run_submit(&run, USB_DEV, cmd, env), 0);
        ASSERT_EQ_INT(devd_run_queued(&run), 1);

        (void) snprintf(tag, sizeof(tag), "PICO_TEST_TAG=changed");
        (void) snprintf(cmd, sizeof(cmd), "tag.sh changed");
        env[1] = NULL;

        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_failed, 0);
        ASSERT_STREQ(read_all(out), "original|queued");

        devd_run_done(&run);
        test_rm_rf(root);
        free(root);
}

/*
 * The bounds: past DEVD_RUN_QUEUE_MAX commands or DEVD_RUN_QUEUE_BYTES_MAX
 * bytes a command is refused with -ENOBUFS and counted, one bigger than the
 * whole queue with -E2BIG; devd_run_done() counts what never started.
 */
static void test_queue_bounds(void) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        size_t big_len = DEVD_RUN_QUEUE_BYTES_MAX / 4 - 1024;
        char *root = test_tmpdir_new(), dev[64], *big, *huge;
        char *big_env[2] = { NULL, NULL };
        DevdRun run;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        fill_slots(&run, 2);

        for (int i = 0; i < DEVD_RUN_QUEUE_MAX; i++)
                ASSERT_EQ_INT(devd_run_submit(&run, devpath_n(dev, sizeof(dev), "b", i), "slow.sh 0", env), 0);

        ASSERT_EQ_INT(devd_run_queued(&run), DEVD_RUN_QUEUE_MAX);
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/over", "slow.sh 0", env), -ENOBUFS);
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/over", "slow.sh 0", env), -ENOBUFS);
        ASSERT_EQ_INT(run.n_dropped, 2);
        ASSERT_EQ_INT(devd_run_queued(&run), DEVD_RUN_QUEUE_MAX);

        /* Shutdown: queued commands are dropped and counted, children left. */
        devd_run_done(&run);
        ASSERT_EQ_INT(devd_run_queued(&run), 0);
        ASSERT_EQ_INT(run.n_dropped, 2 + DEVD_RUN_QUEUE_MAX);
        ASSERT_EQ_INT(run.n_children, DEVD_RUN_CHILDREN_MAX);
        ASSERT_EQ_INT(run.n_started, DEVD_RUN_CHILDREN_MAX);

        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);

        /* Bytes: four environments of a quarter of the cap fit, a fifth does
         * not, and one larger than the whole cap never could. */
        big = malloc(big_len + 1);
        huge = malloc(DEVD_RUN_QUEUE_BYTES_MAX + 16);
        ASSERT_TRUE(big && huge);
        memset(big, 'x', big_len);
        memcpy(big, "BIG=", 4);
        big[big_len] = '\0';
        memset(huge, 'x', DEVD_RUN_QUEUE_BYTES_MAX + 15);
        memcpy(huge, "BIG=", 4);
        huge[DEVD_RUN_QUEUE_BYTES_MAX + 15] = '\0';

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);
        fill_slots(&run, 2);

        big_env[0] = big;
        for (int i = 0; i < 4; i++)
                ASSERT_EQ_INT(devd_run_submit(&run, devpath_n(dev, sizeof(dev), "big", i), "slow.sh 0", big_env),
                              0);

        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/big4", "slow.sh 0", big_env), -ENOBUFS);

        /* Full by bytes with the count far from its bound: a second refusal
         * joins the first episode instead of closing it and opening another. */
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/big5", "slow.sh 0", big_env), -ENOBUFS);
        ASSERT_EQ_INT(run.n_dropped_full, 2);

        big_env[0] = huge;
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/huge", "slow.sh 0", big_env), -E2BIG);
        ASSERT_EQ_INT(devd_run_queued(&run), 4);
        ASSERT_EQ_INT(run.n_dropped, 3);

        /* Room again once they have run, and the episode summarised. */
        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_dropped_full, 0);
        ASSERT_EQ_INT(run.n_started, DEVD_RUN_CHILDREN_MAX + 4);
        ASSERT_EQ_INT(run.queued_bytes, 0);
        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/big4", "slow.sh 0", env), 0);
        drain(&run, 10000);
        ASSERT_EQ_INT(run.n_failed, 0);

        devd_run_done(&run);
        free(big);
        free(huge);
        test_rm_rf(root);
        free(root);
}

/*
 * The child side of test_fork_failure_retry(): one child that does not exit
 * while fork(2) fails, then a queued command that starts on a retry alone.
 */
static void fork_failure_case(const char *root) {
        static char * const env[] = { (char *) "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL };

        struct rlimit saved, one;
        DevdRun run;
        pid_t hang;

        devd_run_init(&run);
        ASSERT_EQ_INT(devd_run_set_helper_dir(&run, root), 0);

        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/hang", "hang.sh 60", env), 0);
        ASSERT_EQ_INT(run.n_children, 1);
        hang = run.children[0].pid;
        ASSERT_TRUE(!devd_run_retry_wanted(&run));

        ASSERT_EQ_INT(getrlimit(RLIMIT_NPROC, &saved), 0);
        one = saved;
        one.rlim_cur = 1;
        ASSERT_EQ_INT(setrlimit(RLIMIT_NPROC, &one), 0);

        ASSERT_EQ_INT(devd_run_submit(&run, "/devices/test/later", "slow.sh 0", env), 0);
        if (run.n_started != 1) {
                (void) setrlimit(RLIMIT_NPROC, &saved);
                (void) kill(hang, SIGKILL);
                fprintf(stderr, "test-devd-run: RLIMIT_NPROC does not make fork(2) fail here\n");
                _exit(77);
        }

        ASSERT_EQ_INT(devd_run_queued(&run), 1);
        ASSERT_TRUE(devd_run_retry_wanted(&run));

        /* Still failing: kept, and a retry still wanted. */
        (void) devd_run_reap(&run);
        ASSERT_EQ_INT(devd_run_queued(&run), 1);
        ASSERT_TRUE(devd_run_retry_wanted(&run));

        /* What the loop's retry timer does once fork works again, with the
         * first child still running and so no SIGCHLD to bring it. */
        ASSERT_EQ_INT(setrlimit(RLIMIT_NPROC, &saved), 0);
        (void) devd_run_reap(&run);
        ASSERT_EQ_INT(devd_run_queued(&run), 0);
        ASSERT_TRUE(!devd_run_retry_wanted(&run));
        ASSERT_EQ_INT(run.n_started, 2);
        ASSERT_EQ_INT(run.n_dropped, 0);

        ASSERT_EQ_INT(kill(hang, SIGKILL), 0);
        drain(&run, 10000);
        ASSERT_EQ_INT(devd_run_pending(&run), 0);
        ASSERT_EQ_INT(run.n_failed, 1);

        devd_run_done(&run);
}

/*
 * RLIMIT_NPROC makes fork(2) fail. Root is exempt from it, so a root run
 * drops to an unprivileged user, in a child so the other cases keep root.
 */
static void test_fork_failure_retry(void) {
        char *root = test_tmpdir_new();
        int status;
        pid_t pid;

        ASSERT_TRUE(root != NULL);
        write_helpers(root);
        write_script(root, "hang.sh", "#!/bin/sh\nexec sleep \"$1\"\n");
        ASSERT_EQ_INT(chmod(root, 0755), 0);

        fflush(NULL);
        pid = fork();
        ASSERT_TRUE(pid >= 0);

        if (pid == 0) {
                if (geteuid() == 0 && (setgid(NOBODY_ID) < 0 || setuid(NOBODY_ID) < 0)) {
                        fprintf(stderr,
                                "test-devd-run: cannot drop to uid %d: %s\n",
                                NOBODY_ID,
                                strerror(errno));
                        _exit(77);
                }

                fork_failure_case(root);
                _exit(0);
        }

        ASSERT_EQ_INT(waitpid(pid, &status, 0), pid);
        test_rm_rf(root);
        free(root);

        ASSERT_TRUE(WIFEXITED(status));
        if (WEXITSTATUS(status) == 77) {
                skipped = true;
                return;
        }

        ASSERT_EQ_INT(WEXITSTATUS(status), 0);
}

int main(void) {
        test_split();
        test_run_end_to_end();
        test_absolute_path_and_failure();
        test_concurrency_cap();
        test_queue_past_cap_in_order();
        test_order_per_device();
        test_queue_owns_copies();
        test_queue_bounds();
        test_fork_failure_retry();

        if (skipped) {
                fprintf(stderr, "test-devd-run: other checks passed, the fork failure case was skipped\n");
                return 77;
        }

        return 0;
}
