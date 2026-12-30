// ps_jinsb_kernel.m — Kernel.h of the jinsb injector (Inject.m) implemented on
// top of PerfScope's lara-f2 krw (socket carrier).  Only the pieces Inject.m
// and Pump.m need: fc_kread, fc_kwrite64, fc_proc, fc_task, fc_strip, app_log.
#import <Foundation/Foundation.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "Kernel.h"
#include "krw.h"

static uint64_t gJProc, gJTask;
static int gJLogCount;

// jinsb logs through app_log(); keep the same breadcrumb file the rest of the
// compat layer writes (Documents/ps_trace.log) and also print to stderr.
void app_log(const char *line) {
    if (!line) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (docs.length) {
        NSString *p = [docs stringByAppendingPathComponent:@"ps_trace.log"];
        FILE *f = fopen(p.UTF8String, "a");
        if (f) { fprintf(f, "[%llu] %s\n", (unsigned long long)(time(NULL) - 0), line); fclose(f); }
    }
    if (gJLogCount++ < 2000) { fprintf(stderr, "[jinsb] %s\n", line); }
}

uint64_t fc_strip(uint64_t pointer) {
    register uint64_t x0 __asm__("x0") = pointer;
    __asm__(".long 0xdac147e0" : "+r"(x0));      // xpacd x0
    return x0;
}

int fc_kread(uint64_t address, void *out, uint32_t size) {
    return krw_kreadbuf(address, out, size) == KRWStatusOK ? 0 : -1;
}

static int kptr(uint64_t p) { uint64_t u = p | 0x0f00000000000000ull; return u >= 0xfffffe0000000000ull && u < 0xfffffffffffff000ull; }

// One aligned qword store, read back afterwards (same contract as jinsb's
// Kernel.m).  The lara socket carrier writes directly: one krw_kwritebuf.
int fc_kwrite64(const char *what, uint64_t address, uint64_t value, int live) {
    uint64_t old = 0, now = 0;
    if ((address & 7) || fc_kread(address, &old, 8)) {
        app_log([[NSString stringWithFormat:@"[K] %s: cannot read 0x%llx", what, address] UTF8String]);
        return -1;
    }
    if (old == value) return 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        int s = krw_kwritebuf(address, &value, 8);
        if (s != KRWStatusOK) {
            app_log([[NSString stringWithFormat:@"[K] %s: store at 0x%llx failed: %@", what, address, krw_last_error()] UTF8String]);
            return -1;
        }
        if (live) return 0;
        for (int i = 0; i < 40; i++) {
            if (fc_kread(address, &now, 8)) return -1;
            if (now == value) return 0;
            usleep(5000);
        }
        app_log([[NSString stringWithFormat:@"[K] %s: 0x%llx reads 0x%llx, wanted 0x%llx (was 0x%llx), attempt %d", what, address, now, value, old, attempt] UTF8String]);
        old = now;
    }
    return -1;
}

// this process' proc: allproc, newest first
static uint64_t find_proc(void) {
    KRWProcessLayout L; if (!krw_process_layout(&L)) return 0;
    KRWInfo I = krw_info();
    uint64_t p = 0; int32_t self = getpid();
    if (fc_kread(L.allproc + I.kernelSlide, &p, 8)) return 0;
    for (int i = 0; i < 4096 && (p = fc_strip(p)) && kptr(p); i++) {
        uint64_t next = 0; int32_t pid = -1;
        if (fc_kread(p, &next, 8) || fc_kread(p + L.procPidOffset, &pid, 4)) return 0;
        if (pid == self) return p;
        p = next;
    }
    return 0;
}

uint64_t fc_proc(void) {
    if (!gJProc) gJProc = find_proc();
    return gJProc;
}

uint64_t fc_task(void) {
    if (gJTask) return gJTask;
    uint64_t proc = fc_proc();
    if (!proc) return 0;
    KRWProcessLayout L; if (!krw_process_layout(&L)) return 0;
    uint64_t ro = 0, back = 0, task = 0;
    if (fc_kread(proc + L.procROOffset, &ro, 8)) return 0;
    ro = fc_strip(ro);
    if (fc_kread(ro, &back, 8) || fc_kread(ro + 8, &task, 8)) return 0;
    task = fc_strip(task);
    if (!kptr(task)) return 0;
    gJTask = task;
    return task;
}
