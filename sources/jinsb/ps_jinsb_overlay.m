// ps_jinsb_overlay.m — floating animated overlay in SpringBoard, built with the
// jinsb call pump (Inject.m/Pump.m) instead of lara-f2's RemoteCall.
#import <Foundation/Foundation.h>
#include <string.h>
#include <stdio.h>
#import "ps_jinsb.h"
#include "Pump.h"
#include "Inject.h"

extern void app_log(const char *line);

static uint64_t gFishWin, gFishIV;
static int gFishBoot;

// ---- pump-call helpers (all calls run on SpringBoard's main queue) --------
static uint64_t JCls(const char *name) {
    uint64_t p = (uint64_t)pump_cstr(&g_pumpA, name);
    return pump_call(&g_pumpA, pump_fn("objc_getClass"), 1, p);
}
static uint64_t JSel(const char *name) {
    uint64_t p = (uint64_t)pump_cstr(&g_pumpA, name);
    return pump_call(&g_pumpA, pump_fn("sel_registerName"), 1, p);
}
// message with up to 4 args (obj, sel already included); retain=1 keeps an
// object result alive (pump slot 1 = objc_retain of slot 0's result)
static uint64_t JMsg(uint64_t obj, const char *sel, uint64_t a1, uint64_t a2,
                     uint64_t a3, uint64_t a4, int retain) {
    uint64_t a[8] = { obj, JSel(sel), a1, a2, a3, a4, 0, 0 };
    return pump_callv(&g_pumpA, pump_fn("objc_msgSend"), a, retain);
}
static uint64_t JStr(const char *s) {
    uint64_t cls = JCls("NSString");
    uint64_t p = (uint64_t)pump_cstr(&g_pumpA, s);
    uint64_t a[8] = { cls, JSel("stringWithUTF8String:"), p, 0, 0, 0, 0, 0 };
    return pump_callv(&g_pumpA, pump_fn("objc_msgSend"), a, 1);
}
static uint64_t JNum(long long v) {
    uint64_t cls = JCls("NSNumber");
    uint64_t a[8] = { cls, JSel("numberWithLongLong:"), (uint64_t)v, 0, 0, 0, 0, 0 };
    return pump_callv(&g_pumpA, pump_fn("objc_msgSend"), a, 1);
}
// NSValue carrying a CGRect (32 bytes + "CGRect" type string in shared scratch)
static uint64_t JValCGRect(double v[4]) {
    uint64_t t = 0;
    void *l = pump_scratch(&g_pumpA, 64, &t);
    memcpy(l, v, 32);
    strcpy((char *)l + 32, "CGRect");
    uint64_t cls = JCls("NSValue");
    uint64_t a[8] = { cls, JSel("valueWithBytes:objCType:"), t, t + 32, 0, 0, 0, 0 };
    return pump_callv(&g_pumpA, pump_fn("objc_msgSend"), a, 1);
}
static void JKVC(uint64_t obj, uint64_t val, const char *key) {
    JMsg(obj, "setValue:forKey:", val, JStr(key), 0, 0, 0);
}

int ps_fish_ready(void) { return gFishBoot; }

int ps_fish_bootstrap(void) {
    if (g_inj_ready) { gFishBoot = 1; return 0; }
    int r = inject_bootstrap();
    if (r == 0) gFishBoot = 1;
    app_log([[NSString stringWithFormat:@"[fish] inject_bootstrap rc=%d ready=%d sbpid=%llu", r, g_inj_ready, g_inj_sbpid] UTF8String]);
    return r;
}

int ps_fish_show(NSArray *paths, double x, double y, double w, double h,
                 char *err, unsigned long cap) {
    if (err && cap) err[0] = 0;
    if (!g_pumpA.L || !g_inj_ready) { snprintf(err, cap, "inject not ready (run /inject first)"); return -1; }
    pump_scratch_reset(&g_pumpA);
    if (gFishWin) ps_fish_hide();

    uint64_t clsApp = JCls("UIApplication");
    uint64_t app = JMsg(clsApp, "sharedApplication", 0, 0, 0, 0, 1);
    if (!app) { snprintf(err, cap, "objc_getClass(UIApplication) or sharedApplication failed"); return -2; }
    uint64_t keyWin = JMsg(app, "keyWindow", 0, 0, 0, 0, 1);
    if (!keyWin) {
        uint64_t wins = JMsg(app, "windows", 0, 0, 0, 0, 1);
        if (wins) keyWin = JMsg(wins, "firstObject", 0, 0, 0, 0, 1);
    }
    uint64_t scene = keyWin ? JMsg(keyWin, "windowScene", 0, 0, 0, 0, 1) : 0;
    if (!scene) { snprintf(err, cap, "no windowScene (app=0x%llx keyWin=0x%llx)", app, keyWin); return -3; }

    uint64_t clsWin = JCls("UIWindow");
    uint64_t winAlloc = JMsg(clsWin, "alloc", 0, 0, 0, 0, 1);
    uint64_t win = winAlloc ? JMsg(winAlloc, "initWithWindowScene:", scene, 0, 0, 0, 1) : 0;
    if (!win) { snprintf(err, cap, "UIWindow initWithWindowScene failed (alloc=0x%llx scene=0x%llx)", winAlloc, scene); return -4; }

    double fr[4] = { x, y, w, h };
    JKVC(win, JValCGRect(fr), "frame");
    JKVC(win, JNum(1000), "windowLevel");
    JKVC(win, JNum(0), "userInteractionEnabled");

    uint64_t clsIV = JCls("UIImageView");
    uint64_t ivAlloc = JMsg(clsIV, "alloc", 0, 0, 0, 0, 1);
    uint64_t iv = ivAlloc ? JMsg(ivAlloc, "init", 0, 0, 0, 0, 1) : 0;
    if (!iv) { snprintf(err, cap, "UIImageView alloc/init failed"); return -5; }
    double ifr[4] = { 0, 0, w, h };
    JKVC(iv, JValCGRect(ifr), "frame");

    // 25 frames -> UIImage array
    NSUInteger n = paths.count; if (n > 64) n = 64;
    uint64_t clsImg = JCls("UIImage");
    uint64_t selI = JSel("imageWithContentsOfFile:");
    uint64_t tarr = 0;
    uint64_t *arr = pump_scratch(&g_pumpA, n * 8, &tarr);
    int got = 0;
    for (NSUInteger i = 0; i < n; i++) {
        id ps = paths[i];
        if (![ps isKindOfClass:NSString.class]) continue;
        uint64_t p = (uint64_t)pump_cstr(&g_pumpA, [(NSString *)ps UTF8String]);
        uint64_t a[8] = { clsImg, selI, p, 0, 0, 0, 0, 0 };
        uint64_t img = pump_callv(&g_pumpA, pump_fn("objc_msgSend"), a, 1);
        if (img) arr[got++] = img;
    }
    if (!got) { snprintf(err, cap, "no frame image could be loaded (%lu paths)", (unsigned long)n); return -6; }
    uint64_t clsArr = JCls("NSArray");
    uint64_t arrObj = JMsg(clsArr, "arrayWithObjects:count:", tarr, (uint64_t)got, 0, 0, 1);
    if (!arrObj) { snprintf(err, cap, "NSArray arrayWithObjects failed (got=%d)", got); return -7; }

    JKVC(iv, arrObj, "animationImages");
    JKVC(iv, JNum(1), "animationDuration");
    JKVC(iv, JNum(0), "animationRepeatCount");
    JMsg(iv, "startAnimating", 0, 0, 0, 0, 0);

    JMsg(win, "addSubview:", iv, 0, 0, 0, 0);
    JKVC(win, JNum(0), "hidden");
    JMsg(win, "makeKeyAndVisible", 0, 0, 0, 0, 0);

    gFishWin = win; gFishIV = iv;
    snprintf(err, cap, "win=0x%llx iv=0x%llx frames=%d", win, iv, got);
    return 0;
}

int ps_fish_hide(void) {
    if (!gFishWin || !g_inj_ready) return -1;
    JMsg(gFishWin, "setHidden:", 1, 0, 0, 0, 0);
    return 0;
}

int ps_fish_remove(void) {
    if (!g_inj_ready) return -1;
    if (gFishIV) {
        JMsg(gFishIV, "stopAnimating", 0, 0, 0, 0, 0);
        JMsg(gFishIV, "removeFromSuperview", 0, 0, 0, 0, 0);
        gFishIV = 0;
    }
    if (gFishWin) {
        JMsg(gFishWin, "setHidden:", 1, 0, 0, 0, 0);
        JMsg(gFishWin, "removeFromSuperview", 0, 0, 0, 0, 0);
        gFishWin = 0;
    }
    return 0;
}
