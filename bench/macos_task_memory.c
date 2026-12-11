/* Benchmark-only task memory telemetry.  It is inert unless dyld injects it. */
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static int write_all(int fd, const char *buffer, size_t length) {
    while (length != 0) {
        ssize_t written = write(fd, buffer, length);
        if (written <= 0) return -1;
        buffer += written;
        length -= (size_t)written;
    }
    return 0;
}

static void sample(const char *phase) {
    const char *path = getenv("CAIRO_BENCH_TASK_MEMORY");
    if (path == NULL || path[0] == '\0') return;

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;

    task_vm_info_data_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t count = TASK_VM_INFO_REV6_COUNT;
    kern_return_t task_status = task_info(mach_task_self(), TASK_VM_INFO,
                                          (task_info_t)&info, &count);
    struct rusage usage;
    int usage_status = getrusage(RUSAGE_SELF, &usage);
    struct timespec now;
    int clock_status = clock_gettime(CLOCK_MONOTONIC, &now);
    int status = (task_status == KERN_SUCCESS && count >= TASK_VM_INFO_REV6_COUNT &&
                  usage_status == 0 && clock_status == 0) ? 0 : -1;

    int64_t ledger_swapins = status == 0 ? info.ledger_swapins : -1;
    int64_t decompressions = status == 0 ? info.decompressions : -1;
    uint64_t compressed_lifetime = status == 0 ? info.compressed_lifetime : 0;
    int64_t physical_footprint_peak = status == 0 ? info.ledger_phys_footprint_peak : -1;
    long long major_faults = status == 0 ? usage.ru_majflt : -1;
    long long minor_faults = status == 0 ? usage.ru_minflt : -1;
    long long monotonic_ns = clock_status == 0
        ? (long long)now.tv_sec * 1000000000LL + now.tv_nsec : -1;

    char line[768];
    int length = snprintf(
        line, sizeof(line),
        "{\"phase\":\"%s\",\"pid\":%d,\"monotonic_ns\":%lld,"
        "\"returned_count\":%u,"
        "\"ledger_swapins\":%lld,\"decompressions\":%lld,"
        "\"compressed_lifetime\":%llu,\"physical_footprint_peak\":%lld,"
        "\"major_faults\":%lld,\"minor_faults\":%lld,\"return_status\":%d}\n",
        phase, (int)getpid(), monotonic_ns, (unsigned)count, (long long)ledger_swapins,
        (long long)decompressions, (unsigned long long)compressed_lifetime,
        (long long)physical_footprint_peak, major_faults, minor_faults, status);
    if (length > 0 && (size_t)length < sizeof(line)) write_all(fd, line, (size_t)length);
    close(fd);
}

__attribute__((constructor)) static void macos_task_memory_start(void) { sample("start"); }
__attribute__((destructor)) static void macos_task_memory_end(void) { sample("end"); }
