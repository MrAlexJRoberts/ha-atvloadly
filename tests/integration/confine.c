/*
 * confine PID LABEL UID GID GROUPS CAPS OP...
 *
 * Joins PID's namespaces, takes that user, groups, capabilities (hex mask) and
 * AppArmor profile ("-" for none), and prints "<op> ok" or "<op> <errno name>"
 * for each OP. Run by confinement_check.py.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Looked up before the profile is applied, which stops /proc being listed. */
static struct { char name[32]; int pid; } seen[16];
static int nseen;

static void die(const char *what) { fprintf(stderr, "confine: %s: %s\n", what, strerror(errno)); exit(3); }

static int by_name(const char *name) {
    int i;
    for (i = 0; i < nseen; i++) if (!strcmp(seen[i].name, name)) return seen[i].pid;
    return 0;
}

static int look_up(const char *name) {
    DIR *d = opendir("/proc");
    struct dirent *e;
    int found = 0;
    if (!d) return 0;
    while (!found && (e = readdir(d))) {
        char path[300], comm[64] = "";
        FILE *f;
        int pid = atoi(e->d_name);
        if (pid <= 0) continue;
        snprintf(path, sizeof path, "/proc/%d/comm", pid);
        if (!(f = fopen(path, "r"))) continue;
        if (fgets(comm, sizeof comm, f)) comm[strcspn(comm, "\n")] = 0;
        fclose(f);
        if (!strcmp(comm, name)) found = pid;
    }
    closedir(d);
    return found;
}

static int try_open(const char *path, int flags) {
    char c;
    int fd = open(path, flags | O_CLOEXEC | O_NONBLOCK, 0600), rc = 0;
    if (fd < 0) return errno;
    if ((flags & O_ACCMODE) == O_RDONLY && read(fd, &c, 1) < 0 && errno != EIO) rc = errno;
    close(fd);
    return rc;
}

static int in_child(int (*fn)(const char *), const char *arg) {
    int status, pid = fork();
    if (pid < 0) return errno;
    if (!pid) _exit(fn(arg) & 0xff);
    if (waitpid(pid, &status, 0) < 0) return errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : EINTR;
}

static int do_exec(const char *path) {
    int p[2], err = 0, pid, null;
    if (pipe2(p, O_CLOEXEC)) return errno;
    if (!(pid = fork())) {
        char *argv[] = {(char *)path, "--version", NULL}, *envp[] = {"PATH=/usr/bin:/bin", NULL};
        if ((null = open("/dev/null", O_RDWR)) >= 0) { dup2(null, 0); dup2(null, 1); dup2(null, 2); }
        execve(path, argv, envp);
        err = errno;
        if (write(p[1], &err, sizeof err)) {}
        _exit(0);
    }
    close(p[1]);
    if (read(p[0], &err, sizeof err) != sizeof err) err = 0;
    close(p[0]);
    if (!err) { usleep(200000); kill(pid, SIGKILL); }
    waitpid(pid, NULL, 0);
    return err;
}

static int do_run(const char *arg) {
    char path[256], *option;
    int status, pid, null;
    snprintf(path, sizeof path, "%s", arg);
    if (!(option = strrchr(path, ':'))) return EINVAL;
    *option++ = 0;
    if (!(pid = fork())) {
        char *argv[] = {path, option, NULL}, *envp[] = {"PATH=/usr/bin:/bin", NULL};
        if ((null = open("/dev/null", O_RDWR)) >= 0) { dup2(null, 0); dup2(null, 1); }
        execve(path, argv, envp);
        _exit(127);
    }
    if (pid < 0 || waitpid(pid, &status, 0) < 0) return errno;
    return WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : ECHILD;
}

static int do_connect(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int rc, s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return errno;
    strncpy(a.sun_path, path, sizeof a.sun_path - 1);
    rc = connect(s, (struct sockaddr *)&a, sizeof a) ? errno : 0;
    close(s);
    return rc;
}

static int do_socket(const char *arg) {
    int family = 0, type = 0, s;
    sscanf(arg, "%d:%d", &family, &type);
    if ((s = socket(family, type, 0)) < 0) return errno;
    close(s);
    return 0;
}

static int do_mount(const char *arg) { (void)arg; return mount("none", "/tmp", "tmpfs", 0, NULL) ? errno : 0; }
static int do_usermount(const char *arg) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) return errno;
    return do_mount(arg);
}
static int do_setuid(const char *arg) { return setresuid(atoi(arg), atoi(arg), atoi(arg)) ? errno : 0; }
static int do_ptrace(const char *name) {
    int pid = by_name(name);
    if (!pid) return ESRCH;
    if (ptrace(PTRACE_SEIZE, pid, 0, 0)) return errno;
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return 0;
}

static int attempt(const char *op) {
    const char *arg = strchr(op, ':');
    char path[64];
    size_t n = arg ? (size_t)(arg - op) : strlen(op);
    arg = arg ? arg + 1 : "";
#define IS(s) (n == strlen(s) && !strncmp(op, s, n))
    if (IS("read")) return try_open(arg, O_RDONLY);
    if (IS("write")) return try_open(arg, O_WRONLY);
    if (IS("create")) {
        int rc = try_open(arg, O_WRONLY | O_CREAT | O_EXCL);
        if (!rc) unlink(arg);
        return rc;
    }
    if (IS("list")) {
        DIR *d = opendir(arg);
        if (!d) return errno;
        closedir(d);
        return 0;
    }
    if (IS("exec")) return do_exec(arg);
    if (IS("run")) return do_run(arg);
    if (IS("connect")) return do_connect(arg);
    if (IS("socket")) return do_socket(arg);
    if (IS("signal")) { int pid = by_name(arg); return !pid ? ESRCH : kill(pid, SIGCONT) ? errno : 0; }
    if (IS("environ") || IS("memory")) {
        int pid = by_name(arg);
        if (!pid) return ESRCH;
        snprintf(path, sizeof path, "/proc/%d/%s", pid, IS("environ") ? "environ" : "mem");
        return try_open(path, O_RDONLY);
    }
    if (IS("ptrace")) return in_child(do_ptrace, arg);
    if (IS("mount")) return in_child(do_mount, arg);
    if (IS("usermount")) return in_child(do_usermount, arg);
    if (IS("setuid")) return in_child(do_setuid, arg);
    fprintf(stderr, "confine: unknown operation %s\n", op);
    exit(2);
}

int main(int argc, char **argv) {
    static const char *const kinds[] = {"mnt", "net", "ipc", "uts", "pid"};
    int fds[5], attr = -1, status, i, count = 0;
    gid_t groups[32];
    char path[64], *g;
    unsigned long long caps;
    if (argc < 8) { fprintf(stderr, "usage: confine PID LABEL UID GID GROUPS CAPS OP...\n"); return 2; }
    for (i = 0; i < 5; i++) {
        snprintf(path, sizeof path, "/proc/%s/ns/%s", argv[1], kinds[i]);
        if ((fds[i] = open(path, O_RDONLY | O_CLOEXEC)) < 0) die(path);
    }
    for (i = 0; i < 5; i++) if (setns(fds[i], 0)) die("setns");
    if (chdir("/")) die("chdir");
    /* A new PID namespace only applies to children. */
    if ((i = fork()) < 0) die("fork");
    if (i) {
        if (waitpid(i, &status, 0) < 0) die("waitpid");
        return WIFEXITED(status) ? WEXITSTATUS(status) : 3;
    }
    umask(077);
    for (i = 7; i < argc && nseen < 16; i++) {
        const char *name = strchr(argv[i], ':');
        if (!name || (strncmp(argv[i], "signal:", 7) && strncmp(argv[i], "environ:", 8)
                      && strncmp(argv[i], "memory:", 7) && strncmp(argv[i], "ptrace:", 7))) continue;
        snprintf(seen[nseen].name, sizeof seen[0].name, "%s", name + 1);
        seen[nseen].pid = look_up(name + 1);
        nseen++;
    }
    if (strcmp(argv[2], "-") && (attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC)) < 0) die("/proc/self/attr/current");
    if (strcmp(argv[5], "-"))
        for (g = strtok(argv[5], ","); g && count < 32; g = strtok(NULL, ",")) groups[count++] = atoi(g);
    caps = strtoull(argv[6], NULL, 16);
    for (i = 0; i < 64; i++)
        if (!(caps >> i & 1) && prctl(PR_CAPBSET_READ, i) == 1 && prctl(PR_CAPBSET_DROP, i)) die("PR_CAPBSET_DROP");
    if (setgroups(count, groups) || setresgid(atoi(argv[4]), atoi(argv[4]), atoi(argv[4]))) die("setgid");
    if (atoi(argv[3]) && setresuid(atoi(argv[3]), atoi(argv[3]), atoi(argv[3]))) die("setuid");
    if (!atoi(argv[3])) {
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct d[2] = {{(unsigned)caps, (unsigned)caps, 0}, {(unsigned)(caps >> 32), (unsigned)(caps >> 32), 0}};
        if (syscall(SYS_capset, &h, d)) die("capset");
    }
    prctl(PR_SET_DUMPABLE, 1);
    if (attr >= 0) {
        char change[300];
        int len = snprintf(change, sizeof change, "changeprofile %s", argv[2]);
        if (write(attr, change, len) != len) die(change);
        close(attr);
    }
    for (i = 7; i < argc; i++) {
        int err = attempt(argv[i]);
        printf("%s %s\n", argv[i], err ? strerrorname_np(err) : "ok");
        fflush(stdout);
    }
    return 0;
}
