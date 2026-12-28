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


// ---- RemoteCall UI helpers: floating overlay inside SpringBoard -------------
// All arguments are integers/pointers (our RC only sets x0..x7); floats are
// avoided by using KVC + NSValue/NSNumber for frames, durations, etc.

static uint64_t gPSUIScratch = 0;
static uint64_t gPSUIScratchUsed = 0;
static uint64_t gPSUIWindow = 0;
static uint64_t gPSUIImgView = 0;

static uint64_t PSRC(RemoteCall *rc, const char *fn, uint64_t *a, NSUInteger n) {
    void *fp = dlsym(RTLD_DEFAULT, fn);
    if (!fp) return 0;
    return (uint64_t)[rc doRemoteCallStableWithTimeout:1500 functionName:(char *)fn
                                         functionPointer:fp args:a argCount:n];
}

static BOOL PSUIScratch(RemoteCall *rc) {
    if (gPSUIScratch) return YES;
    uint64_t ma[6] = {(uint64_t)-1, 0x400000, 3, 0x1002, (uint64_t)-1, 0}; // mmap NULL PROT_RW MAP_PRIVATE|ANON noreserve? (0x1002 = PRIVATE|ANON)
    uint64_t m = PSRC(rc, "mmap", ma, 6);
    if (!m || m == (uint64_t)-1) return NO;
    gPSUIScratch = m; gPSUIScratchUsed = 0;
    return YES;
}

static uint64_t PSUIStr(RemoteCall *rc, NSString *s) {
    if (!PSUIScratch(rc)) return 0;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger len = d.length + 1;
    if (gPSUIScratchUsed + len + 16 > 0x400000) return 0;
    uint64_t a = gPSUIScratch + gPSUIScratchUsed;
    if (d.length) [rc remote_write:a from:d.bytes size:d.length];
    uint8_t z = 0;
    [rc remote_write:a + d.length from:&z size:1];
    gPSUIScratchUsed += (((uint64_t)len + 7) & ~7ULL);
    return a;
}

static uint64_t PSCls(RemoteCall *rc, const char *name) {
    NSString *n = [NSString stringWithUTF8String:name];
    uint64_t sp = PSUIStr(rc, n);
    if (!sp) return 0;
    uint64_t a[1] = {sp};
    return PSRC(rc, "objc_getClass", a, 1);
}

static uint64_t PSSel(RemoteCall *rc, const char *name) {
    uint64_t sp = PSUIStr(rc, [NSString stringWithUTF8String:name]);
    if (!sp) return 0;
    uint64_t a[1] = {sp};
    return PSRC(rc, "sel_registerName", a, 1);
}

// objc_msgSend(obj, sel, a1, a2, a3) — up to 3 extra args beyond sel.
static uint64_t PSMsg(RemoteCall *rc, uint64_t obj, const char *sel, uint64_t a1, uint64_t a2, uint64_t a3) {
    uint64_t s = PSSel(rc, sel);
    if (!s || !obj) return 0;
    uint64_t a[5] = {obj, s, a1, a2, a3};
    return PSRC(rc, "objc_msgSend", a, 5);
}

static uint64_t PSNum(RemoteCall *rc, long long v) {
    uint64_t c = PSCls(rc, "NSNumber");
    uint64_t s = PSSel(rc, "numberWithLongLong:");
    if (!c || !s) return 0;
    uint64_t a[3] = {c, s, (uint64_t)v};
    return PSRC(rc, "objc_msgSend", a, 3);
}

// set KVC key to a struct value (CGRect/CGPoint/CGSize -> "NSValue valueWithBytes:objCType:")
static BOOL PSSetStructKVC(RemoteCall *rc, uint64_t obj, const char *key, const void *bytes, size_t size, const char *type) {
    if (!PSUIScratch(rc)) return NO;
    uint64_t baddr = gPSUIScratch + gPSUIScratchUsed;
    gPSUIScratchUsed += (((uint64_t)size + 0xF) & ~0xFULL);
    if (gPSUIScratchUsed + 0x100 > 0x400000) return NO;
    [rc remote_write:baddr from:bytes size:size];
    uint64_t tstr = PSUIStr(rc, [NSString stringWithUTF8String:type]);
    uint64_t nsv = PSCls(rc, "NSValue");
    uint64_t sel1 = PSSel(rc, "valueWithBytes:objCType:");
    if (!nsv || !sel1) return NO;
    uint64_t a1[4] = {nsv, sel1, baddr, tstr};
    uint64_t val = PSRC(rc, "objc_msgSend", a1, 4);
    if (!val) return NO;
    uint64_t k = PSUIStr(rc, [NSString stringWithUTF8String:key]);
    return PSMsg(rc, obj, "setValue:forKey:", val, k, 0) != 0;
}

// Invoke [obj selName:...] on the TARGET process's MAIN THREAD via NSInvocation.
// UIKit requires window creation on the main thread; our Terminus session runs on
// a non-main thread, so objc_msgSend straight from it returns nil for UIWindow init.
// (Same technique Cyanide's r_msg2_main uses.)
static uint64_t PSMainMsg(RemoteCall *rc, uint64_t obj, const char *selName,
                          int nargs, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    if (!obj || !selName) return 0;
    uint64_t sel = PSSel(rc, selName);
    if (!sel) return 0;
    uint64_t sig = PSMsg(rc, obj, "methodSignatureForSelector:", sel, 0, 0);
    if (!sig) return 0;
    uint64_t clsInv = PSCls(rc, "NSInvocation");
    if (!clsInv) return 0;
    uint64_t a[3] = {clsInv, PSSel(rc, "invocationWithMethodSignature:"), sig};
    uint64_t inv = PSRC(rc, "objc_msgSend", a, 3);
    if (!inv) return 0;
    PSMsg(rc, inv, "setTarget:", obj, 0, 0);
    PSMsg(rc, inv, "setSelector:", sel, 0, 0);
    uint64_t vals[4] = {a0, a1, a2, a3};
    for (int i = 0; i < nargs && i < 4; i++) {
        if (gPSUIScratchUsed + 16 > 0x400000) return 0;
        uint64_t addr = gPSUIScratch + gPSUIScratchUsed;
        gPSUIScratchUsed += 16;
        [rc remote_write:addr from:&vals[i] size:8];
        PSMsg(rc, inv, "setArgument:atIndex:", addr, (uint64_t)(i + 2), 0);
    }
    PSMsg(rc, inv, "retainArguments", 0, 0, 0);
    uint64_t selInvoke = PSSel(rc, "invoke");
    uint64_t selPerf = PSSel(rc, "performSelectorOnMainThread:withObject:waitUntilDone:");
    if (!selInvoke || !selPerf) return 0;
    uint64_t ap[5] = {inv, selPerf, selInvoke, 0, 1};
    PSRC(rc, "objc_msgSend", ap, 5);
    uint64_t rvAddr = gPSUIScratchUsed + gPSUIScratch;
    if (gPSUIScratchUsed + 16 <= 0x400000) {
        gPSUIScratchUsed += 16;
        uint64_t z = 0;
        [rc remote_write:rvAddr from:&z size:8];
        PSMsg(rc, inv, "getReturnValue:", rvAddr, 0, 0);
        uint64_t rv = 0;
        [rc remote_read:&rv from:rvAddr size:8];
        return rv;
    }
    return 0;
}

int ps_lara_rcui_show(NSArray<NSString *> *paths, double x, double y, double w, double h,
                      char *err, unsigned long cap) {
    if (err && cap) err[0] = 0;
    if (!gPSRemoteCall) { snprintf(err, cap, "rc not initialized"); return -1; }
    RemoteCall *rc = gPSRemoteCall;
    if (!PSUIScratch(rc)) { snprintf(err, cap, "remote scratch mmap failed"); return -2; }
    if (gPSUIWindow) { /* already shown: hide the old one first */
        PSMsg(rc, gPSUIWindow, "setHidden:", 1, 0, 0);
    }
    // iOS 13+: a UIWindow only works when created with a UIWindowScene.
    uint64_t clsApp = PSCls(rc, "UIApplication");
    uint64_t app = clsApp ? PSMsg(rc, clsApp, "sharedApplication", 0, 0, 0) : 0;
    uint64_t keyWin = app ? PSMsg(rc, app, "keyWindow", 0, 0, 0) : 0;
    if (!keyWin && app) {
        uint64_t wins = PSMsg(rc, app, "windows", 0, 0, 0);
        uint64_t cnt = wins ? PSMsg(rc, wins, "count", 0, 0, 0) : 0;
        if (cnt > 0) keyWin = PSMsg(rc, wins, "objectAtIndex:", 0, 0, 0);
    }
    uint64_t scene = keyWin ? PSMsg(rc, keyWin, "windowScene", 0, 0, 0) : 0;
    if (!scene) { snprintf(err, cap, "no windowScene app=0x%llx keyWin=0x%llx", app, keyWin); return -5; }
    uint64_t clsWin = PSCls(rc, "UIWindow");
    if (!clsWin) { snprintf(err, cap, "objc_getClass(UIWindow) failed"); return -3; }
    uint64_t winAlloc = PSMainMsg(rc, clsWin, "alloc", 0, 0, 0, 0, 0);
    if (!winAlloc) { snprintf(err, cap, "UIWindow alloc failed"); return -4; }
    uint64_t win = PSMainMsg(rc, winAlloc, "initWithWindowScene:", 1, scene, 0, 0, 0);
    if (!win) { snprintf(err, cap, "UIWindow initWithWindowScene failed app=0x%llx keyWin=0x%llx scene=0x%llx winAlloc=0x%llx", app, keyWin, scene, winAlloc); return -5; }
    // frame = {{x,y},{w,h}}
    double fr[4] = {x, y, w, h};
    if (!PSSetStructKVC(rc, win, "frame", fr, sizeof fr, "CGRect")) {
        snprintf(err, cap, "window frame KVC failed"); return -6;
    }
    // windowLevel: high via KVC (NSNumber) so it floats above the UI
    uint64_t nl = PSNum(rc, 1000);
    uint64_t kw = PSUIStr(rc, @"windowLevel");
    PSMainMsg(rc, win, "setValue:forKey:", 2, nl, kw, 0, 0);
    // userInteractionEnabled = NO
    uint64_t n0 = PSNum(rc, 0);
    PSMainMsg(rc, win, "setValue:forKey:", 2, n0, PSUIStr(rc, @"userInteractionEnabled"), 0, 0);
    PSMainMsg(rc, win, "setValue:forKey:", 2, n0, PSUIStr(rc, @"hidden"), 0, 0);   // hidden until ready

    // UIImageView
    uint64_t clsIV = PSCls(rc, "UIImageView");
    uint64_t iv = PSMsg(rc, clsIV, "alloc", 0, 0, 0);
    iv = PSMsg(rc, iv, "init", 0, 0, 0);
    if (!iv) { snprintf(err, cap, "UIImageView init failed"); return -7; }
    double fr2[4] = {0, 0, w, h};
    PSSetStructKVC(rc, iv, "frame", fr2, sizeof fr2, "CGRect");

    // animationImages: array of UIImage
    uint64_t clsImg = PSCls(rc, "UIImage");
    uint64_t selImg = PSSel(rc, "imageWithContentsOfFile:");
    uint64_t n = paths.count;
    if (n > 64) n = 64;
    if (n > 0) {
        uint64_t *imgs = calloc(n, sizeof(uint64_t));
        int got = 0;
        for (NSUInteger i = 0; i < n; i++) {
            uint64_t p = PSUIStr(rc, paths[i]);
            if (!p) continue;
            uint64_t a[3] = {clsImg, selImg, p};
            uint64_t img = PSRC(rc, "objc_msgSend", a, 3);
            if (img) imgs[got++] = img;
        }
        if (got > 0) {
            uint64_t arrAddr = gPSUIScratch + gPSUIScratchUsed;
            gPSUIScratchUsed += (((uint64_t)got * 8 + 0xF) & ~0xFULL);
            [rc remote_write:arrAddr from:imgs size:got * 8];
            uint64_t clsArr = PSCls(rc, "NSArray");
            uint64_t selArr = PSSel(rc, "arrayWithObjects:count:");
            uint64_t a[4] = {clsArr, selArr, arrAddr, (uint64_t)got};
            uint64_t arr = PSRC(rc, "objc_msgSend", a, 4);
            if (arr) PSMsg(rc, iv, "setValue:forKey:", arr, PSUIStr(rc, @"animationImages"), 0);
        }
        free(imgs);
    }
    // animationDuration = 0.83s -> KVC with NSNumber integer 1 ; repeatCount 0
    uint64_t nd = PSNum(rc, 1);
    PSMsg(rc, iv, "setValue:forKey:", nd, PSUIStr(rc, @"animationDuration"), 0);
    uint64_t nr = PSNum(rc, 0);
    PSMsg(rc, iv, "setValue:forKey:", nr, PSUIStr(rc, @"animationRepeatCount"), 0);

    PSMainMsg(rc, iv, "startAnimating", 0, 0, 0, 0, 0);
    PSMainMsg(rc, win, "addSubview:", 1, iv, 0, 0, 0);

    PSMainMsg(rc, win, "makeKeyAndVisible", 0, 0, 0, 0, 0);
    uint64_t n1 = PSNum(rc, 1);
    PSMainMsg(rc, win, "setValue:forKey:", 2, n1, PSUIStr(rc, @"hidden"), 0, 0);

    gPSUIWindow = win; gPSUIImgView = iv;
    return 0;
}

int ps_lara_rcui_hide(void) {
    if (!gPSRemoteCall || !gPSUIWindow) return -1;
    uint64_t n1 = PSNum(gPSRemoteCall, 1);
    PSMsg(gPSRemoteCall, gPSUIWindow, "setValue:forKey:", n1, PSUIStr(gPSRemoteCall, @"hidden"), 0);
    return 0;
}

int ps_lara_rcui_remove(void) {
    if (!gPSRemoteCall) return -1;
    if (gPSUIImgView) {
        PSMsg(gPSRemoteCall, gPSUIImgView, "stopAnimating", 0, 0, 0);
        PSMsg(gPSRemoteCall, gPSUIImgView, "removeFromSuperview", 0, 0, 0);
        gPSUIImgView = 0;
    }
    if (gPSUIWindow) {
        PSMsg(gPSRemoteCall, gPSUIWindow, "removeFromSuperview", 0, 0, 0);
        uint64_t n1 = PSNum(gPSRemoteCall, 1);
        PSMsg(gPSRemoteCall, gPSUIWindow, "setValue:forKey:", n1, PSUIStr(gPSRemoteCall, @"hidden"), 0);
        gPSUIWindow = 0;
    }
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
void ps_lara_shutdown(void) {
    // 必须先撤掉 RemoteCall（还 SpringBoard 线程的 exception port / exc_guard），
    // 否则 app 退出后 SpringBoard 会 respring/重启。
    ps_lara_rc_destroy();
    ds_fini();
}
