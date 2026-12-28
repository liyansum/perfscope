// ps_krw_compat.m — implements the legacy krw.h API on top of the lara-f2
// engine (libkrw.m + krw_bridge.m + TaskRop RemoteCall).  The old Terminus
// sources are no longer compiled into the app.
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>

#include "krw.h"
#include "libkrw.h"
#include "krw_bridge.h"
#include "offsets.h"
#include "offsets_profile.h"
#include "ps_krw_compat.h"
#import "RemoteCall.h"

static NSString *gPSErr = @"";
static RemoteCall *gPSRemoteCall = nil;

static void PSSetErr(NSString *s) { gPSErr = s ?: @""; }

// ---- breadcrumb trace (Documents/ps_trace.log) -----------------------------
static void PSTrace(const char *fmt, ...) {
    char msg[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return;
    NSString *p = [docs stringByAppendingPathComponent:@"ps_trace.log"];
    FILE *f = fopen(p.UTF8String, "a");
    if (f) { fprintf(f, "[%llu] %s\n", (unsigned long long)(time(NULL)), msg); fclose(f); }
}

// ---- lara callback trampolines (ds_* take C function pointers) -------------
static char gPSLastStatusC[256] = {0};
static char gPSLastLogC[512] = {0};
static void PSTrace(const char *fmt, ...);
static void PSStatusCB(const char *s) { if (s) { snprintf(gPSLastStatusC, sizeof gPSLastStatusC, "%s", s); PSTrace("status: %s", s); } }
static void PSLogCB(const char *s) { if (s) { snprintf(gPSLastLogC, sizeof gPSLastLogC, "%s", s); PSTrace("log: %s", s); } }
static void PSProgressCB(double p) { (void)p; }

// Mirrors laramgr.run(): lara's app calls ds_run() on a global queue after
// registering callbacks.  We do the same (instead of running ds_run directly
// on the HTTP handler queue).
static int PSRunDS(void) {
    if (ds_is_ready()) return 0;
    PSTrace("ds_run: setting callbacks");
    ds_set_log_callback(PSLogCB);
    ds_set_progress_callback(PSProgressCB);
    ds_set_status_callback(PSStatusCB);
    PSTrace("ds_run: start");
    __block int res = -3;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        res = ds_run();
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(180 * NSEC_PER_SEC)));
    PSTrace("ds_run: done res=%d ready=%d status=%s", res, ds_is_ready() ? 1 : 0, gPSLastStatusC);
    return res;
}

NSString *ps_lara_diag(void) {
    NSMutableString *o = [NSMutableString string];
    const char *m = lara_profile_current_machine();
    const char *b = lara_profile_current_build();
    [o appendFormat:@"machine=%s build=%s\n", m ?: "?", b ?: "?"];
    [o appendFormat:@"profile_ready=%d\n", lara_profile_ready() ? 1 : 0];
    const char *cp = lara_profile_cached_path(m, b);
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *cache = cp ? [NSString stringWithUTF8String:cp] : nil;
    NSDictionary *attrs = cache ? [fm attributesOfItemAtPath:cache error:NULL] : nil;
    [o appendFormat:@"cache_path=%s\ncache_exists=%d size=%llu\n", cp ?: "?", attrs ? 1 : 0,
       attrs ? [attrs fileSize] : 0ULL];
    NSString *bundled = [NSBundle.mainBundle pathForResource:@"lara_profile_signed" ofType:@"json"];
    [o appendFormat:@"bundled=%d\n", bundled ? 1 : 0];
    [o appendFormat:@"ds_ready=%d\n", ds_is_ready() ? 1 : 0];
    [o appendFormat:@"last_status=%s\n", gPSLastStatusC];
    return o;
}

static BOOL PSPrepareProfile(void) {
    if (lara_profile_ready()) return YES;
    PSTrace("PSPrepareProfile: start");
    const char *m = lara_profile_current_machine();
    const char *b = lara_profile_current_build();
    const char *cpath = lara_profile_cached_path(m, b);
    if (cpath && cpath[0]) {
        NSString *cache = [NSString stringWithUTF8String:cpath];
        NSFileManager *fm = NSFileManager.defaultManager;
        if (![fm fileExistsAtPath:cache]) {
            NSString *bundled = [NSBundle.mainBundle pathForResource:@"lara_profile_signed" ofType:@"json"];
            if (bundled) {
                [fm createDirectoryAtPath:cache.stringByDeletingLastPathComponent
                    withIntermediateDirectories:YES attributes:nil error:NULL];
                [fm copyItemAtPath:bundled toPath:cache error:NULL];
            }
        }
    }
    PSTrace("PSPrepareProfile: cache step done, calling lara_profile_init");
    if (!lara_profile_init(NULL, NULL)) {
        PSTrace("PSPrepareProfile: lara_profile_init FAILED");
        PSSetErr([NSString stringWithFormat:@"lara_profile_init failed (%s/%s)",
                  m ?: "?", b ?: "?"]);
        return NO;
    }
    PSTrace("PSPrepareProfile: profile ready OK");
    return YES;
}

int ps_lara_init(char *errorOut, unsigned long errorCap) {
    if (ds_is_ready()) return 0;
    if (!PSPrepareProfile()) {
        if (errorOut && errorCap) snprintf(errorOut, errorCap, "%s", gPSErr.UTF8String);
        return -1;
    }
    int r = PSRunDS();
    if (r != 0) {
        PSSetErr([NSString stringWithFormat:@"ds_run rc=%d", r]);
        if (errorOut && errorCap) snprintf(errorOut, errorCap, "%s", gPSErr.UTF8String);
        return r;
    }
    return 0;
}

int ps_lara_rc_init(const char *processName, char *errorOut, unsigned long errorCap) {
    if (!ds_is_ready()) { if (errorOut) snprintf(errorOut, errorCap, "krw not ready"); return -1; }
    if (!processName || !processName[0]) processName = "SpringBoard";
    if (gPSRemoteCall) { return 0; }
    NSString *p = [NSString stringWithUTF8String:processName];
    NSString *logPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"rc_capture.log"];

    int fd = open(logPath.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    int saved1 = dup(1), saved2 = dup(2);
    if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
    RemoteCall *rc = [[RemoteCall alloc] initWithProcess:p useMigFilterBypass:NO];
    fflush(stdout); fflush(stderr);
    if (fd >= 0) {
        if (saved1 >= 0) dup2(saved1, 1);
        if (saved2 >= 0) dup2(saved2, 2);
        if (saved1 >= 0) close(saved1);
        if (saved2 >= 0) close(saved2);
        close(fd);
    }
    NSString *log = [NSString stringWithContentsOfFile:logPath encoding:NSUTF8StringEncoding error:NULL] ?: @"";
    PSTrace("rc capture (%lu): %s", (unsigned long)log.length, log.UTF8String);
    if (!rc) {
        NSString *e = [RemoteCall lastInitError] ?: @"RemoteCall init failed";
        if (errorOut && errorCap) {
            NSString *tail = log.length > 1200 ? [log substringFromIndex:log.length - 1200] : log;
            snprintf(errorOut, errorCap, "%s || %s", e.UTF8String, tail.UTF8String);
        }
        return -1;
    }
    gPSRemoteCall = rc;
    return 0;
}

void ps_lara_rc_destroy(void) {
    if (gPSRemoteCall) { [gPSRemoteCall destroyRemoteCall]; gPSRemoteCall = nil; }
}

int ps_lara_rc_ready(void) { return gPSRemoteCall != nil; }

int ps_lara_rc_call(const char *fn, const uint64_t *args, int nargs,
                    uint64_t *retOut, char *errorOut, unsigned long errorCap) {
    if (!gPSRemoteCall) { if (errorOut) snprintf(errorOut, errorCap, "rc not initialized"); return -1; }
    if (!fn || !fn[0]) { if (errorOut) snprintf(errorOut, errorCap, "no fn"); return -1; }
    void *fp = dlsym(RTLD_DEFAULT, fn);
    if (!fp) { if (errorOut) snprintf(errorOut, errorCap, "dlsym(%s) failed", fn); return -2; }
    uint64_t a[8] = {0};
    if (nargs < 0) nargs = 0;
    if (nargs > 8) nargs = 8;
    for (int i = 0; i < nargs; i++) a[i] = args[i];
    uint64_t r = (uint64_t)[gPSRemoteCall doRemoteCallStableWithTimeout:1500
                     functionName:(char *)fn functionPointer:fp args:a argCount:(NSUInteger)nargs];
    if (retOut) *retOut = r;
    return 0;
}

int ps_lara_rc_system(const char *cmd, uint64_t *retOut,
                      char *errorOut, unsigned long errorCap) {
    if (!gPSRemoteCall) { if (errorOut) snprintf(errorOut, errorCap, "rc not initialized"); return -1; }
    if (!cmd) { if (errorOut) snprintf(errorOut, errorCap, "no cmd"); return -1; }
    uint64_t margs[6] = {0, 0x4000, 3, 0x1002, (uint64_t)-1, 0};   // PROT_RW, MAP_PRIVATE|MAP_ANON
    uint64_t mem = (uint64_t)[gPSRemoteCall doRemoteCallStableWithTimeout:1500
                        functionName:(char *)"mmap" functionPointer:(void *)mmap args:margs argCount:6];
    if (!mem || mem == (uint64_t)-1) {
        if (errorOut) snprintf(errorOut, errorCap, "remote mmap failed (0x%llx)", mem);
        return -2;
    }
    BOOL w = [gPSRemoteCall remote_write:mem string:cmd];
    if (!w) {
        if (errorOut) snprintf(errorOut, errorCap, "remote_write of cmd failed");
        return -3;
    }
    void *sysfn = dlsym(RTLD_DEFAULT, "system");
    if (!sysfn) { if (errorOut) snprintf(errorOut, errorCap, "dlsym(system) failed"); return -4; }
    uint64_t sargs[1] = {mem};
    uint64_t r = (uint64_t)[gPSRemoteCall doRemoteCallStableWithTimeout:4000
                     functionName:(char *)"system" functionPointer:sysfn args:sargs argCount:1];
    uint64_t uargs[2] = {mem, 0x4000};
    [gPSRemoteCall doRemoteCallStableWithTimeout:1500 functionName:(char *)"munmap"
                                functionPointer:(void *)munmap args:uargs argCount:2];
    if (retOut) *retOut = r;
    return 0;
}


// ---- legacy krw.h API ------------------------------------------------------

int krw_init(krw_log_block_t logger) {
    PSTrace("krw_init: enter ready=%d", ds_is_ready() ? 1 : 0);
    if (ds_is_ready()) return KRWStatusOK;
    if (!PSPrepareProfile()) { PSTrace("krw_init: profile failed: %s", gPSErr.UTF8String); return KRWStatusPrimitiveFailed; }
    PSTrace("krw_init: profile ok, calling ds_run");
    int r = PSRunDS();
    if (r != 0) {
        PSSetErr([NSString stringWithFormat:@"lara ds_run rc=%d", r]);
        if (logger) logger(gPSErr);
        return KRWStatusPrimitiveFailed;
    }
    return KRWStatusOK;
}

int krw_deinit(void) {
    ps_lara_rc_destroy();
    ds_fini();
    return 0;
}

BOOL krw_is_ready(void) { return ds_is_ready(); }

int krw_kreadbuf(uint64_t kaddr, void *output, size_t size) {
    if (!ds_is_ready()) return KRWStatusNotReady;
    int r = kread_buf(kaddr, output, size);
    if (r != 0) { PSSetErr([NSString stringWithFormat:@"kread_buf 0x%llx len %zu rc=%d",
                            kaddr, size, r]); return KRWStatusPrimitiveFailed; }
    return KRWStatusOK;
}

int krw_kwritebuf(uint64_t kaddr, const void *input, size_t size) {
    if (!ds_is_ready()) return KRWStatusNotReady;
    int r = kwrite_buf(kaddr, input, size);
    if (r != 0) { PSSetErr([NSString stringWithFormat:@"kwrite_buf 0x%llx len %zu rc=%d",
                            kaddr, size, r]); return KRWStatusPrimitiveFailed; }
    return KRWStatusOK;
}

int krw_kread_bulk_session_begin(void) { return KRWStatusOK; }
int krw_kread_bulk_session_end(void) { return KRWStatusOK; }
int krw_transport_quiesce(uint32_t timeout_ms) { (void)timeout_ms; return KRWStatusOK; }

int krw_kwrite64_exact(uint64_t kaddr, uint64_t value) {
    return kwrite64(kaddr, value) == 0 ? KRWStatusOK : KRWStatusPrimitiveFailed;
}

int krw_kzero64(uint64_t kaddr) { return krw_kwrite64_exact(kaddr, 0); }

int krw_kmax64(uint64_t kaddr, uint64_t value) {
    uint64_t old = 0;
    if (kread64(kaddr, &old) != 0) return KRWStatusPrimitiveFailed;
    if (old >= value) return KRWStatusOK;
    return krw_kwrite64_exact(kaddr, value);
}

int krw_kwrite64_observed(uint64_t kaddr, uint64_t value) {
    if (krw_kwrite64_exact(kaddr, value) != KRWStatusOK) return KRWStatusPrimitiveFailed;
    uint64_t back = 0;
    if (kread64(kaddr, &back) != 0 || back != value) return KRWStatusVerificationFailed;
    return KRWStatusOK;
}

int krw_run_probe(void) { return ds_is_ready() ? KRWStatusOK : KRWStatusNotReady; }
int krw_run_bulk_probe(void) { return krw_run_probe(); }

KRWInfo krw_info(void) {
    KRWInfo i; memset(&i, 0, sizeof i);
    if (ds_is_ready()) {
        i.kernelSlide = kslide();
        i.kernelBase = kbase();
    } else {
        const krw_ctx_t *c = krw_ctx();
        if (c) { i.kernelSlide = c->slide; i.kernelBase = c->kernel_base; }
    }
    i.readableBase = 0xffff800000000000ULL;
    i.readableSize = 0x7fffffffffffULL;
    i.primitiveReadSize = 8;
    i.sourceGuardSize = 48;
    i.bulkReadWindowSize = 16;
    i.capabilities = KRWCapabilityArbitraryMappedRead | KRWCapabilityArbitraryMappedWrite;
    return i;
}

BOOL krw_process_layout(KRWProcessLayout *layout) {
    if (!layout) return NO;
    if (!gProfileExtra.allproc) return NO;
    memset(layout, 0, sizeof *layout);
    layout->allproc = gProfileExtra.allproc;
    layout->procPidOffset = off_proc_p_pid;
    layout->procROOffset = off_proc_p_proc_ro;
    layout->procROCredOffset = off_proc_ro_p_ucred;
    layout->credLabelOffset = off_ucred_cr_label;
    layout->labelSandboxOffset = off_label_l_perpolicy_sandbox;
    return YES;
}

NSString *krw_last_error(void) { return gPSErr ?: @""; }

// ---- krw_safe (krws_*) compat: forward to the lara engine ----------------
#include <stdio.h>
#include <unistd.h>

int krws_kreadbuf(uint64_t address, void *output, size_t size) {
    return krw_kreadbuf(address, output, size);
}
int krws_kwritebuf(uint64_t address, const void *input, size_t size) {
    return krw_kwritebuf(address, input, size);
}

// ---- rootshell (rs_*) compat ---------------------------------------------
// The ucred elevation of the Terminus branch is disabled: struct ucred lives
// in the RO zone (ZONE_ID_KAUTH_CRED, ZC_READONLY) on iOS 27; a direct write
// data-aborts. rs_run_command is a plain uid-501 /bin/sh (same as before).
NSString *rs_root_elevate(NSString **detail) {
    if (detail) *detail = @"ucred zone is ZC_READONLY on iOS 27 — not attempted";
    return @"ROOT disabled (RO zone)";
}
NSString *rs_root_drop(void) { return @"nothing to drop"; }
NSString *rs_status(void) {
    return [NSString stringWithFormat:@"uid=%d euid=%d (lara engine; ucred elevation disabled)",
            getuid(), geteuid()];
}
NSString *rs_run_command(NSString *command, int *exitStatus, NSTimeInterval timeout) {
    (void)timeout;
    if (exitStatus) *exitStatus = -1;
    if (!command.length) return @"";
    FILE *f = popen(command.UTF8String, "r");
    if (!f) return [NSString stringWithFormat:@"popen: %s", strerror(errno)];
    NSMutableData *out = [NSMutableData data];
    char buf[4096]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) [out appendBytes:buf length:n];
    int st = pclose(f);
    if (exitStatus) *exitStatus = (st >= 0 && (st & 0x7f) == 0) ? ((st >> 8) & 0xff) : st;
    NSString *s = [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding];
    return s ?: @"";
}
BOOL rs_shell_listen(uint16_t port, NSString **error) {
    (void)port;
    if (error) *error = @"rs_shell_listen not implemented in lara-engine build (use /shell?cmd=)";
    return NO;
}
void rs_shell_close(void) {}

NSString *ps_lara_trace(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"ps_trace.log"];
    NSString *all = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:NULL];
    if (!all || all.length == 0) return @"(no trace)";
    NSArray<NSString *> *lines = [all componentsSeparatedByString:@"\n"];
    NSUInteger n = lines.count;
    NSUInteger from = n > 60 ? n - 60 : 0;
    NSArray<NSString *> *tail = [lines subarrayWithRange:NSMakeRange(from, n - from)];
    return [tail componentsJoinedByString:@"\n"];
}

void ps_trace_mark(const char *msg) { PSTrace("mark: %s", msg ?: "?"); }

int ps_lara_ready(void) { return ds_is_ready() ? 1 : 0; }
void ps_lara_shutdown(void) { ds_fini(); }
