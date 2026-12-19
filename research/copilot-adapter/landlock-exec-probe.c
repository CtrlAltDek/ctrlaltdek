#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/memfd.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int copy_executable(const char *source_path) {
    char buf[8192];
    int source = open(source_path, O_RDONLY | O_CLOEXEC);
    int dest = memfd_create("synthetic-executable", 0);
    if (source < 0 || dest < 0) return -1;
    ssize_t n;
    while ((n = read(source, buf, sizeof(buf))) > 0) {
        ssize_t pos = 0;
        while (pos < n) {
            ssize_t written = write(dest, buf + pos, n - pos);
            if (written <= 0) return -1;
            pos += written;
        }
    }
    close(source);
    if (n < 0 || fchmod(dest, 0700) < 0) return -1;
    return dest;
}

static void run(int kind, const char *allowed_path, const char *denied_path, const char *loader_path) {
    int memfd = -1;
    if (kind == 3 && (memfd = copy_executable(allowed_path)) < 0) _exit(70);
    struct landlock_ruleset_attr rules = { .handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE };
    int rulesfd = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (rulesfd < 0) _exit(71);
    int allowed = open(allowed_path, O_PATH | O_CLOEXEC);
    if (allowed < 0) _exit(72);
    struct landlock_path_beneath_attr rule = { .allowed_access = LANDLOCK_ACCESS_FS_EXECUTE, .parent_fd = allowed };
    if (syscall(SYS_landlock_add_rule, rulesfd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0) _exit(73);
    close(allowed);
    int loader = open(loader_path, O_PATH | O_CLOEXEC);
    if (loader < 0) _exit(78);
    rule.parent_fd = loader;
    if (syscall(SYS_landlock_add_rule, rulesfd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0) _exit(79);
    close(loader);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) _exit(74);
    if (syscall(SYS_landlock_restrict_self, rulesfd, 0) < 0) _exit(75);
    close(rulesfd);
    if (kind == 2 && (memfd = copy_executable(allowed_path)) < 0) _exit(76);
    char *args[] = { "synthetic-probe", NULL };
    if (kind == 0) execve(allowed_path, args, environ);
    if (kind == 1) execve(denied_path, args, environ);
    if (kind == 2 || kind == 3) fexecve(memfd, args, environ);
    if (kind == 4) {
        char *loader_args[] = { "loader", (char *)denied_path, NULL };
        execve(loader_path, loader_args, environ);
    }
    _exit(errno == EACCES ? 13 : 77);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <true-binary> <false-binary> <dynamic-loader>\n", argv[0]);
        return 2;
    }
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    printf("landlock_abi=%ld\n", abi);
    if (abi < 1) return 2;
    const char *names[] = { "allowed", "denied-file", "memfd-after", "memfd-before", "loader-bypass" };
    const int expected[] = { 0, 13, 13, 13, 13 };
    int failed = 0;
    for (int kind = 0; kind < 5; kind++) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid == 0) run(kind, argv[1], argv[2], argv[3]);
        int status;
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) return 2;
        int result = WEXITSTATUS(status);
        printf("%s=%d (expected %d)\n", names[kind], result, expected[kind]);
        if (result != expected[kind]) failed = 1;
    }
    return failed;
}
