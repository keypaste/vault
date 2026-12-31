// macOS process counters for the synthetic benchmark's own child processes.
#define _DARWIN_C_SOURCE
#include <libproc.h>
#include <mach/mach_time.h>
#include <spawn.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static double seconds(struct timeval t) {
    return (double)t.tv_sec + (double)t.tv_usec / 1e6;
}

// Observe a separate batch after the child's ready prompt. This is a sampled lower bound.
static int watch(pid_t pid) {
    struct pollfd stop = {.fd = STDIN_FILENO, .events = POLLIN};
    const struct timespec delay = {.tv_nsec = 50000};
    struct rusage_info_v4 r;
    unsigned long long rss = 0, footprint = 0;
    unsigned samples = 0;
    if (pid <= 0) return 3;
    for (;;) {
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&r)) return 3;
        if (rss < r.ri_resident_size) rss = r.ri_resident_size;
        if (footprint < r.ri_phys_footprint) footprint = r.ri_phys_footprint;
        if (++samples == 1) {
            puts("ready");
            fflush(stdout);
        }
        int state = poll(&stop, 1, 0);
        if (state < 0) return 9;
        if (state > 0) break;
        nanosleep(&delay, NULL);
    }
    printf("%llu %llu %u\n", rss, footprint, samples);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--watch") == 0) {
        return watch((pid_t)strtol(argv[2], NULL, 10));
    }
    if (argc < 2) return 2;
    struct rusage_info_v4 r;
    if (argc == 3 && strcmp(argv[1], "--live") == 0) {
        pid_t pid = (pid_t)strtol(argv[2], NULL, 10);
        if (pid <= 0 || proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&r)) return 3;
        mach_timebase_info_data_t clock;
        if (mach_timebase_info(&clock) != KERN_SUCCESS) return 8;
        double cpu = (double)(r.ri_user_time + r.ri_system_time) * clock.numer / clock.denom;
        printf("%llu %llu %.0f\n", r.ri_resident_size, r.ri_phys_footprint, cpu);
        return 0;
    }
    pid_t pid;
    siginfo_t info;
    struct rusage usage;
    int status;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    if (posix_spawn(&pid, argv[1], NULL, NULL, argv + 1, environ)) return 4;
    if (waitid(P_PID, pid, &info, WEXITED | WNOWAIT)) return 5;
    uint64_t ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - start;
    // Release the child only after reading the kernel's lifetime counters.
    int rc = proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&r);
    if (wait4(pid, &status, 0, &usage) != pid || rc) return 6;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return 7;
    fprintf(stderr, "metrics %llu %.6f %.6f %ld %llu %llu %llu %llu %ld %ld\n",
            ns, seconds(usage.ru_utime), seconds(usage.ru_stime), usage.ru_maxrss,
            r.ri_lifetime_max_phys_footprint, r.ri_logical_writes, r.ri_instructions,
            r.ri_cycles, usage.ru_minflt, usage.ru_majflt);
    return 0;
}
