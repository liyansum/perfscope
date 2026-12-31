// PerfScope — performance observability app
// Target: iPhone15,2 (A16, T8120) / iOS 27.0.1 (24A446)
// Phase 1 (read-only):
//   - Terminus (ANE) kernel r/w session + sandbox token
//   - HID vendor sensors: SoC / PMU / charger temperatures, rails (V/I)
//   - Battery & adapter via IOPS / IOKit
//   - thermalState / low power mode / thermal pressure notify
//   - IOReport permission probe (CPU/GPU residency & energy)
//   - IORegistry probe for CLPC / PMGR / PMP nodes

#import <objc/message.h>
#import "krw.h"
#import "ps_krw_compat.h"
#import "krw_safe.h"
#import "rootshell.h"
#import "sandbox_token.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <notify.h>
#import <dlfcn.h>
#import <errno.h>
#include <string.h>
#include <math.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <fcntl.h>
#import <mach/mach.h>

extern int64_t sandbox_extension_consume(const char *token);

// lara bridge: AppleSmartIO 对象/DART 走查（krw_bridge.m），输出走 stdout
extern void ds_smartio_probe(void);
// libkrw PTOV 表（PA->VA），socket-carrier setup 时填
extern uint64_t krw_ptov_pub(uint64_t pa);
extern int krw_ptov_count_pub(void);
extern int krw_ptov_dump_pub(uint64_t *pa, uint64_t *va, uint32_t *pages, int max);

// /smartio: 调 ds_smartio_probe() 并把它的 stdout 抓回来（临时文件 + dup2）
static NSString *PSCaptureSmartIOProbe(void)
{
    NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"smartio_probe.txt"];
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    int fd = open(tmp.UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { if (saved >= 0) close(saved); return @"smartio: open tmp failed"; }
    dup2(fd, STDOUT_FILENO);
    close(fd);
    ds_smartio_probe();
    fflush(stdout);
    if (saved >= 0) { dup2(saved, STDOUT_FILENO); close(saved); }
    NSString *out = [NSString stringWithContentsOfFile:tmp encoding:NSUTF8StringEncoding error:NULL];
    return out.length ? out : @"smartio: (no output)";
}

// hex string -> bytes; returns count
static int PSHexDecode(NSString *s, uint8_t *out, int maxlen)
{
    const char *h = s.UTF8String;
    size_t hn = strlen(h);
    int n = 0;
    for (size_t i = 0; i + 1 < hn && n < maxlen; i += 2) {
        char duo[3] = { h[i], h[i+1], 0 };
        unsigned v = 0;
        if (sscanf(duo, "%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
    }
    return n;
}

static NSString *SysVal(const char *name)
{
    char buf[128] = {0};
    size_t len = sizeof buf;
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:buf] ?: @"?";
}

#pragma mark - HID vendor sensors (IOHIDEventSystemClient, private)

typedef CFTypeRef (*HIDCreateFn)(CFAllocatorRef);
typedef void      (*HIDSetMatchingFn)(CFTypeRef, CFDictionaryRef);
typedef CFArrayRef (*HIDCopyServicesFn)(CFTypeRef);
typedef CFTypeRef (*HIDCopyPropertyFn)(CFTypeRef, CFStringRef);
typedef CFTypeRef (*HIDCopyEventFn)(CFTypeRef, int64_t, int32_t, int64_t);
typedef double    (*HIDGetFloatFn)(CFTypeRef, int32_t);

static HIDSetMatchingFn  gHIDSetMatching;
static HIDCopyServicesFn gHIDCopyServices;
static HIDCopyPropertyFn gHIDCopyProperty;
static HIDCopyEventFn    gHIDCopyEvent;
static HIDGetFloatFn     gHIDGetFloat;
static CFTypeRef         gHIDClient = NULL;
static int               gHIDState;      // 0 = untried, 1 = ok, -1 = failed

static BOOL HIDInit(NSString **errOut)
{
    if (gHIDState) { if (gHIDState < 0 && errOut) *errOut = @"HID client 不可用"; return gHIDState > 0; }
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) { gHIDState = -1; if (errOut) *errOut = @"dlopen IOKit 失败"; return NO; }
    HIDCreateFn create = (HIDCreateFn)dlsym(h, "IOHIDEventSystemClientCreate");
    gHIDSetMatching  = (HIDSetMatchingFn)dlsym(h, "IOHIDEventSystemClientSetMatching");
    gHIDCopyServices = (HIDCopyServicesFn)dlsym(h, "IOHIDEventSystemClientCopyServices");
    gHIDCopyProperty = (HIDCopyPropertyFn)dlsym(h, "IOHIDServiceClientCopyProperty");
    gHIDCopyEvent    = (HIDCopyEventFn)dlsym(h, "IOHIDServiceClientCopyEvent");
    gHIDGetFloat     = (HIDGetFloatFn)dlsym(h, "IOHIDEventGetFloatValue");
    if (!create || !gHIDSetMatching || !gHIDCopyServices || !gHIDCopyProperty || !gHIDCopyEvent || !gHIDGetFloat) {
        gHIDState = -1; if (errOut) *errOut = @"HID 符号缺失"; return NO;
    }
    gHIDClient = create(kCFAllocatorDefault);
    if (!gHIDClient) { gHIDState = -1; if (errOut) *errOut = @"IOHIDEventSystemClientCreate 返回 NULL"; return NO; }
    gHIDState = 1;
    return YES;
}

static NSString *HIDSMCKey(uint32_t loc)
{
    if (!loc) return @"";
    uint8_t b[4] = {(uint8_t)(loc >> 24), (uint8_t)(loc >> 16), (uint8_t)(loc >> 8), (uint8_t)loc};
    for (int i = 0; i < 4; i++) if (b[i] < 0x20 || b[i] > 0x7e) return @"";
    return [[NSString alloc] initWithBytes:b length:4 encoding:NSASCIIStringEncoding] ?: @"";
}

typedef struct {
    CFTypeRef svc;
    NSString *name;
    NSString *key;
    int usagePage;
    int usage;
} HIDService;

// Collect services for a page (and optional usage), then read one event each.
static NSArray<NSString *> *HIDReadPage(NSDictionary *matching, int page, int usageFilter,
                                        int64_t eventType, NSString **errOut)
{
    if (!HIDInit(errOut)) return nil;
    gHIDSetMatching(gHIDClient, (__bridge CFDictionaryRef)matching);
    CFArrayRef refs = gHIDCopyServices(gHIDClient);
    NSArray *list = refs ? CFBridgingRelease(refs) : @[];
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (id item in list) {
        CFTypeRef svc = (__bridge CFTypeRef)item;
        int page = ((NSNumber *)CFBridgingRelease(gHIDCopyProperty(svc, CFSTR("PrimaryUsagePage"))) ?: @0).intValue;
        int usage = ((NSNumber *)CFBridgingRelease(gHIDCopyProperty(svc, CFSTR("PrimaryUsage"))) ?: @0).intValue;
        (void)page;
        if (usageFilter && usage != usageFilter) continue;
        NSString *name = (NSString *)CFBridgingRelease(gHIDCopyProperty(svc, CFSTR("Product")));
        if (![name isKindOfClass:NSString.class]) name = @"?";
        NSNumber *locN = (NSNumber *)CFBridgingRelease(gHIDCopyProperty(svc, CFSTR("LocationID")));
        NSString *key = HIDSMCKey(locN ? locN.unsignedIntValue : 0);
        CFTypeRef ev = gHIDCopyEvent(svc, eventType, 0, 0);
        if (!ev) continue;
        double v = gHIDGetFloat(ev, (int32_t)(eventType << 16));
        CFRelease(ev);
        if (!isfinite(v)) continue;
        // page 0xff08 usage 2 = current (A), 3 = voltage (V); page 0xff00 usage 5 = temperature (C)
        NSString *fmt;
        if (usage == 2) fmt = [NSString stringWithFormat:@"%-4@ %-22@ %9.3f A", key, name, v];
        else if (usage == 3) fmt = [NSString stringWithFormat:@"%-4@ %-22@ %9.3f V", key, name, v];
        else if (usage == 5) fmt = [NSString stringWithFormat:@"%-4@ %-22@ %9.2f °C", key, name, v];
        else fmt = [NSString stringWithFormat:@"%-4@ %-22@ %10.3f (u=%d)", key, name, v, usage];
        [lines addObject:fmt];
    }
    [lines sortUsingSelector:@selector(compare:)];
    return lines;
}

#pragma mark - Battery / adapter (IOPSCopyPowerSourcesInfo)

typedef CFTypeRef     (*PSInfoFn)(void);
typedef CFArrayRef    (*PSListFn)(CFTypeRef);
typedef CFDictionaryRef (*PSDescFn)(CFTypeRef, CFTypeRef);
typedef CFDictionaryRef (*PSAdapterFn)(void);

static NSString *DictBrief(NSDictionary *d, NSUInteger maxItems)
{
    if (![d isKindOfClass:NSDictionary.class]) return @"(not a dict)";
    NSMutableArray *parts = [NSMutableArray array];
    NSArray *keys = [d.allKeys sortedArrayUsingSelector:@selector(compare:)];
    for (id k in keys) {
        if (parts.count >= maxItems) { [parts addObject:@"…"]; break; }
        id v = d[k];
        [parts addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
    }
    return [parts componentsJoinedByString:@", "];
}

static NSArray<NSString *> *ReadPowerSources(void)
{
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) return @[@"IOKit dlopen 失败"];
    PSInfoFn info = (PSInfoFn)dlsym(h, "IOPSCopyPowerSourcesInfo");
    PSListFn list = (PSListFn)dlsym(h, "IOPSCopyPowerSourcesList");
    PSDescFn desc = (PSDescFn)dlsym(h, "IOPSGetPowerSourceDescription");
    PSAdapterFn adapter = (PSAdapterFn)dlsym(h, "IOPSCopyExternalPowerAdapterDetails");
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    if (info && list && desc) {
        CFTypeRef blob = info();
        CFArrayRef items = blob ? list(blob) : NULL;
        NSArray *arr = items ? CFBridgingRelease(items) : @[];
        for (id item in arr) {
            // IOPSGetPowerSourceDescription follows the Get rule (+0): do NOT
            // transfer ownership to ARC — over-releasing it makes CFRelease(blob)
            // die inside __CFArrayReleaseValues.
            NSDictionary *d = (__bridge NSDictionary *)desc(blob, (__bridge CFTypeRef)item);
            [out addObject:[NSString stringWithFormat:@"PS: %@", DictBrief(d, 14)]];
        }
        if (blob) CFRelease(blob);
    } else {
        [out addObject:@"IOPSCopyPowerSourcesInfo 符号缺失"];
    }
    if (adapter) {
        NSDictionary *a = (NSDictionary *)CFBridgingRelease(adapter());
        [out addObject:a ? [NSString stringWithFormat:@"ADAPTER: %@", DictBrief(a, 16)]
                         : @"ADAPTER: (null)"];
    }
    return out;
}

#pragma mark - Thermal / limits

static NSString *ThermalStateName(void)
{
    switch (NSProcessInfo.processInfo.thermalState) {
        case NSProcessInfoThermalStateNominal:  return @"nominal";
        case NSProcessInfoThermalStateFair:     return @"fair";
        case NSProcessInfoThermalStateSerious:  return @"serious";
        case NSProcessInfoThermalStateCritical: return @"critical";
    }
    return @"?";
}

static NSString *PressureName(uint64_t v)
{
    switch (v) {
        case 0:  return @"nominal";
        case 10: return @"light";
        case 20: return @"moderate";
        case 30: return @"heavy";
        case 40: return @"trapping";
        case 50: return @"sleeping";
    }
    return v < 10 ? @"legacy" : @"?";
}

static NSString *ReadLimitsBlock(void)
{
    int token = 0; uint64_t v = 0; BOOL ok = NO;
    if (notify_register_check("com.apple.system.thermalpressurelevel", &token) == NOTIFY_STATUS_OK) {
        if (notify_get_state(token, &v) == NOTIFY_STATUS_OK) ok = YES;
        notify_cancel(token);
    }
    return [NSString stringWithFormat:
        @"thermalState=%@  lowPowerMode=%d  pressure=%@",
        ThermalStateName(), NSProcessInfo.processInfo.lowPowerModeEnabled ? 1 : 0,
        ok ? [NSString stringWithFormat:@"%llu(%@)", v, PressureName(v)] : @"unavailable"];
}

#pragma mark - IOReport (proper subscription + 1s delta sample)

typedef CFMutableDictionaryRef (*IRCopyGroupFn)(CFStringRef, CFStringRef, uint64_t, uint64_t, uint64_t);
typedef void (*IRMergeFn)(CFMutableDictionaryRef, CFMutableDictionaryRef, CFTypeRef);
typedef CFTypeRef (*IRCreateSubFn)(void *, CFMutableDictionaryRef, CFMutableDictionaryRef *, uint64_t, CFTypeRef);
typedef CFTypeRef (*IRCreateSamplesFn)(CFTypeRef, CFMutableDictionaryRef, CFTypeRef);
typedef CFTypeRef (*IRDeltaFn)(CFTypeRef, CFTypeRef, CFTypeRef);
typedef CFStringRef (*IRGetStrFn)(CFDictionaryRef);
typedef int32_t (*IRStateCountFn)(CFDictionaryRef);
typedef CFStringRef (*IRStateNameFn)(CFDictionaryRef, int32_t);
typedef int64_t (*IRStateResFn)(CFDictionaryRef, int32_t);
typedef int64_t (*IRSimpleFn)(CFDictionaryRef, int32_t);

static void IRCopyStr(CFStringRef ref, char *buf, size_t n)
{
    buf[0] = 0;
    if (ref) CFStringGetCString(ref, buf, (CFIndex)n, kCFStringEncodingUTF8);
}

static NSArray<NSString *> *IOReportProbe(void)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    void *h = dlopen("/usr/lib/libIOReport.dylib", RTLD_NOW);
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/IOReport.framework/IOReport", RTLD_NOW);
    if (!h) { [out addObject:@"IOReport: dlopen 失败"]; return out; }
    IRCopyGroupFn copyGroup = (IRCopyGroupFn)dlsym(h, "IOReportCopyChannelsInGroup");
    IRMergeFn mergeCh = (IRMergeFn)dlsym(h, "IOReportMergeChannels");
    IRCreateSubFn createSub = (IRCreateSubFn)dlsym(h, "IOReportCreateSubscription");
    IRCreateSamplesFn createSamples = (IRCreateSamplesFn)dlsym(h, "IOReportCreateSamples");
    IRDeltaFn deltaFn = (IRDeltaFn)dlsym(h, "IOReportCreateSamplesDelta");
    IRGetStrFn getGroup = (IRGetStrFn)dlsym(h, "IOReportChannelGetGroup");
    IRGetStrFn getSubGroup = (IRGetStrFn)dlsym(h, "IOReportChannelGetSubGroup");
    IRGetStrFn getName = (IRGetStrFn)dlsym(h, "IOReportChannelGetChannelName");
    IRGetStrFn getUnit = (IRGetStrFn)dlsym(h, "IOReportChannelGetUnitLabel");
    IRStateCountFn stateCount = (IRStateCountFn)dlsym(h, "IOReportStateGetCount");
    IRStateNameFn stateName = (IRStateNameFn)dlsym(h, "IOReportStateGetNameForIndex");
    IRStateResFn stateRes = (IRStateResFn)dlsym(h, "IOReportStateGetResidency");
    IRSimpleFn simpleVal = (IRSimpleFn)dlsym(h, "IOReportSimpleGetIntegerValue");
    if (!copyGroup || !mergeCh || !createSub || !createSamples || !deltaFn ||
        !getGroup || !getName || !getUnit || !stateCount || !stateName || !stateRes || !simpleVal) {
        [out addObject:@"IOReport: 关键符号缺失"];
        return out;
    }

    static const char *gs[][2] = {
        {"CPU Stats", "CPU Complex Performance States"},
        {"CPU Stats", "CPU Core Performance States"},
        {"GPU Stats", "GPU Performance States"},
        {"GPU Stats", NULL},
        {"Energy Model", NULL},
        {"PMP", "Energy"}, {"PMP0", "Energy"}, {"PMP1", "Energy"},
        {"PMP2", "Energy"}, {"PMP3", "Energy"},
        {"backlight report", NULL},
    };
    CFMutableDictionaryRef merged = NULL;
    for (unsigned i = 0; i < sizeof(gs) / sizeof(gs[0]); i++) {
        CFStringRef g = CFStringCreateWithCString(NULL, gs[i][0], kCFStringEncodingUTF8);
        CFStringRef sg = gs[i][1] ? CFStringCreateWithCString(NULL, gs[i][1], kCFStringEncodingUTF8) : NULL;
        CFMutableDictionaryRef ch = copyGroup(g, sg, 0, 0, 0);
        if (!ch) {
            [out addObject:[NSString stringWithFormat:@"chan %s/%s → NULL", gs[i][0], gs[i][1] ?: "(null)"]];
        } else {
            [out addObject:[NSString stringWithFormat:@"chan %s/%s → dict %ld",
                            gs[i][0], gs[i][1] ?: "(null)", (long)CFDictionaryGetCount(ch)]];
            if (!merged) merged = ch;
            else { mergeCh(merged, ch, NULL); CFRelease(ch); }
        }
        if (g) CFRelease(g);
        if (sg) CFRelease(sg);
    }
    if (!merged) { [out addObject:@"IOReport: 无任何可用通道"]; return out; }

    CFMutableDictionaryRef desired = CFDictionaryCreateMutableCopy(NULL, 0, merged);
    CFRelease(merged);
    CFMutableDictionaryRef subd = NULL;
    CFTypeRef sub = createSub(NULL, desired, &subd, 0, NULL);
    CFRelease(desired);
    if (!sub || !subd) {
        [out addObject:[NSString stringWithFormat:@"IOReportCreateSubscription → NULL (sub=%p subd=%p errno=%d)",
                        sub, subd, errno]];
        if (sub) CFRelease(sub);
        if (subd) CFRelease(subd);
        return out;
    }
    [out addObject:@"subscription ok"];
    CFTypeRef s1 = createSamples(sub, subd, NULL);
    usleep(1000 * 1000);
    CFTypeRef s2 = createSamples(sub, subd, NULL);
    CFTypeRef delta = (s1 && s2) ? deltaFn(s1, s2, NULL) : NULL;
    if (!delta) {
        [out addObject:[NSString stringWithFormat:@"samples/delta 失败 (s1=%p s2=%p)", s1, s2]];
    } else {
        CFArrayRef arr = NULL;
        CFTypeRef v = CFDictionaryGetValue((CFDictionaryRef)delta, CFSTR("IOReportChannels"));
        if (v && CFGetTypeID(v) == CFArrayGetTypeID()) arr = (CFArrayRef)v;
        CFIndex n = arr ? CFArrayGetCount(arr) : 0;
        [out addObject:[NSString stringWithFormat:@"delta channels=%ld", (long)n]];
        for (CFIndex i = 0; i < n; i++) {
            CFDictionaryRef ch = (CFDictionaryRef)CFArrayGetValueAtIndex(arr, i);
            if (!ch || CFGetTypeID(ch) != CFDictionaryGetTypeID()) continue;
            char grp[64], sg[64], nm[128], un[32];
            IRCopyStr(getGroup(ch), grp, sizeof grp);
            IRCopyStr(getSubGroup(ch), sg, sizeof sg);
            IRCopyStr(getName(ch), nm, sizeof nm);
            IRCopyStr(getUnit(ch), un, sizeof un);
            if (!strcmp(grp, "CPU Stats") || !strcmp(grp, "GPU Stats")) {
                int32_t sc = stateCount(ch);
                NSMutableString *states = [NSMutableString string];
                for (int32_t k = 0; k < sc && k < 40; k++) {
                    char sn[48];
                    IRCopyStr(stateName(ch, k), sn, sizeof sn);
                    [states appendFormat:@"%s=%lld ", sn, (long long)stateRes(ch, k)];
                }
                [out addObject:[NSString stringWithFormat:@"[%@/%@] %@ unit=%@ states=%d: %@",
                                grp, sg, nm, un, sc, states]];
            } else if (!strcmp(grp, "Energy Model")) {
                long long v2 = simpleVal(ch, 0);
                [out addObject:[NSString stringWithFormat:@"[%@] %@ = %lld %@  (1s delta)", grp, nm, v2, un]];
            } else {
                long long v2 = simpleVal ? simpleVal(ch, 0) : 0;
                [out addObject:[NSString stringWithFormat:@"[%@/%@] %@ unit=%@ val=%lld",
                                grp, sg, nm, un, v2]];
            }
        }
    }
    if (delta) CFRelease(delta);
    if (s1) CFRelease(s1);
    if (s2) CFRelease(s2);
    CFRelease(subd);
    if (sub) CFRelease(sub);
    return out;
}

#pragma mark - IORegistry enumeration (find CLPC / PMGR / PMP / cpu nodes)

typedef int (*IOMatchServicesFn)(uint32_t, CFDictionaryRef, uint32_t *);
typedef uint32_t (*IONextFn)(uint32_t);
typedef int (*IONameFn)(uint32_t, char *, size_t);
typedef CFTypeRef (*IOCopyPropFn)(uint32_t, CFStringRef, CFAllocatorRef, uint32_t);

static NSArray<NSString *> *RegistryProbeFiltered(NSString *filter, int maxList)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) return @[@"IOKit dlopen 失败"];
    typedef CFMutableDictionaryRef (*MatchingFn)(const char *);
    MatchingFn matching = (MatchingFn)dlsym(h, "IOServiceMatching");
    IOMatchServicesFn getServices = (IOMatchServicesFn)dlsym(h, "IOServiceGetMatchingServices");
    IONextFn nextObj = (IONextFn)dlsym(h, "IOIteratorNext");
    IONameFn getName = (IONameFn)dlsym(h, "IORegistryEntryGetName");
    IOCopyPropFn copyProp = (IOCopyPropFn)dlsym(h, "IORegistryEntryCreateCFProperty");
    int (*rel)(uint32_t) = dlsym(h, "IOObjectRelease");
    if (!matching || !getServices || !nextObj || !getName || !copyProp || !rel)
        return @[@"IORegistry 符号缺失"];

    NSString *flt = (filter ?: @"clpc,pmgr,pmp,cpu,voltage,cltm,dvfs").lowercaseString;
    NSMutableArray<NSString *> *tokens = [NSMutableArray array];
    for (NSString *t in [flt componentsSeparatedByString:@","])
        if (t.length) [tokens addObject:t];
    if (maxList <= 0 || maxList > 500) maxList = 80;

    CFMutableDictionaryRef m = matching("IOService");
    uint32_t it = 0;
    int kr = m ? getServices(0, m, &it) : -1;
    if (kr != 0 || !it) return @[[NSString stringWithFormat:@"IOServiceGetMatchingServices kr=%d", kr]];
    int total = 0, hits = 0;
    for (uint32_t o = nextObj(it); o; o = nextObj(it)) {
        total++;
        char nm[128] = {0};
        getName(o, nm, sizeof nm);
        NSString *n = [NSString stringWithUTF8String:nm] ?: @"?";
        NSString *cls = (NSString *)CFBridgingRelease(copyProp(o, CFSTR("IOClass"), NULL, 0)) ?: @"?";
        NSString *ln = n.lowercaseString, *lc = cls.lowercaseString;
        BOOL hit = NO;
        for (NSString *t in tokens)
            if ([ln containsString:t] || [lc containsString:t]) { hit = YES; break; }
        if (hit && hits < maxList) {
            [out addObject:[NSString stringWithFormat:@"%@  [%@]", n, cls]];
            hits++;
        }
        if (rel) rel(o);
    }
    if (rel) rel(it);
    [out insertObject:[NSString stringWithFormat:@"IOService total=%d matched=%@ hits=%d (filter=%@)",
                       total, filter ?: @"(default)", hits, filter ?: @"clpc,pmgr,pmp,cpu,voltage,cltm,dvfs"] atIndex:0];
    return out;
}

static NSArray<NSString *> *RegistryProbe(void) { return RegistryProbeFiltered(nil, 80); }

static NSString *BriefVal(id v)
{
    if ([v isKindOfClass:NSString.class]) {
        NSString *t = (NSString *)v;
        return t.length > 120 ? [[t substringToIndex:120] stringByAppendingString:@"…"] : t;
    }
    if ([v isKindOfClass:NSData.class]) {
        NSData *d = (NSData *)v;
        NSMutableString *b = [NSMutableString stringWithFormat:@"<data %lu B", (unsigned long)d.length];
        NSUInteger n = MIN(d.length, (NSUInteger)96);
        const uint8_t *px = d.bytes;
        for (NSUInteger i = 0; i < n; i++) [b appendFormat:@"%02x", px[i]];
        if (d.length > n) [b appendString:@"…"];
        [b appendString:@">"];
        return b;
    }
    if ([v isKindOfClass:NSArray.class]) {
        NSArray *a = (NSArray *)v;
        if (a.count <= 8) return [a description];
        return [NSString stringWithFormat:@"<array %lu>", (unsigned long)a.count];
    }
    if ([v isKindOfClass:NSDictionary.class])
        return [NSString stringWithFormat:@"<dict %lu>", (unsigned long)[(NSDictionary *)v count]];
    if ([v isKindOfClass:NSNumber.class]) return [v description];
    return [NSString stringWithFormat:@"<%@>", NSStringFromClass([v class]) ?: @"?"];
}

typedef CFTypeRef (*IOCopyProp2Fn)(uint32_t, CFStringRef, CFAllocatorRef, uint32_t);
typedef int (*IOCopyPropsFn)(uint32_t, CFMutableDictionaryRef *, CFAllocatorRef, uint32_t);

static NSArray<NSString *> *RegistryDetailFiltered(NSString *filter, NSUInteger maxKeys, int maxObjs)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) return @[@"IOKit dlopen 失败"];
    typedef CFMutableDictionaryRef (*MatchingFn)(const char *);
    MatchingFn matching = (MatchingFn)dlsym(h, "IOServiceMatching");
    int (*getServices)(uint32_t, CFDictionaryRef, uint32_t *) = dlsym(h, "IOServiceGetMatchingServices");
    uint32_t (*nextObj)(uint32_t) = dlsym(h, "IOIteratorNext");
    int (*getName)(uint32_t, char *, size_t) = dlsym(h, "IORegistryEntryGetName");
    IOCopyProp2Fn copyProp = (IOCopyProp2Fn)dlsym(h, "IORegistryEntryCreateCFProperty");
    IOCopyPropsFn copyProps = (IOCopyPropsFn)dlsym(h, "IORegistryEntryCreateCFProperties");
    int (*rel)(uint32_t) = dlsym(h, "IOObjectRelease");
    if (!matching || !getServices || !nextObj || !getName || !copyProp || !copyProps || !rel)
        return @[@"IORegistry 符号缺失"];

    NSString *flt = (filter ?: @"clpc,pmp,pmgr,cpus,cpu0,cpu1,cpu2,cpu3,cpu4,cpu5,AppleCLPC,ApplePMPv2,ApplePMPFirmware,AppleT8120PMGR,AppleSMCHighVoltageCharger").lowercaseString;
    NSMutableArray<NSString *> *tokens = [NSMutableArray array];
    for (NSString *t in [flt componentsSeparatedByString:@","])
        if (t.length) [tokens addObject:t];
    if (maxKeys == 0) maxKeys = 60;

    CFMutableDictionaryRef m = matching("IOService");
    uint32_t it = 0;
    if (!m || getServices(0, m, &it) != 0 || !it) return @[@"IOService 枚举失败"];
    int found = 0;
    for (uint32_t o = nextObj(it); o; o = nextObj(it)) {
        char nm[128] = {0};
        getName(o, nm, sizeof nm);
        NSString *n = [NSString stringWithUTF8String:nm] ?: @"?";
        CFMutableDictionaryRef pd = NULL;
        int pr = copyProps(o, &pd, kCFAllocatorDefault, 0);
        NSDictionary *d = (pr == 0 && pd) ? (NSDictionary *)CFBridgingRelease(pd) : nil;
        NSString *cls = [d[@"IOClass"] isKindOfClass:NSString.class] ? d[@"IOClass"] : @"?";
        NSString *ln = n.lowercaseString, *lc = cls.lowercaseString;
        BOOL hit = NO;
        for (NSString *t in tokens)
            if ([ln containsString:t] || [lc containsString:t]) { hit = YES; break; }
        if (!hit) { rel(o); continue; }
        if (found < maxObjs) {
            [out addObject:[NSString stringWithFormat:@"—— %@ [%@] props=%lu", n, cls, (unsigned long)d.count]];
            NSArray *keys = [d.allKeys sortedArrayUsingSelector:@selector(compare:)];
            NSUInteger shown = 0;
            for (id k in keys) {
                if (shown >= maxKeys) { [out addObject:@"     …"]; break; }
                [out addObject:[NSString stringWithFormat:@"     %@ = %@", k, BriefVal(d[k])]];
                shown++;
            }
            found++;
        }
        rel(o);
    }
    rel(it);
    if (!found) [out addObject:@"未找到匹配节点属性"];
    return out;
}

static NSArray<NSString *> *RegistryDetail(void)
{
    return RegistryDetailFiltered(nil, 60, 40);
}

static NSObject *HidLock(void)
{
    static NSObject *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [NSObject new]; });
    return l;
}

static void SnapLines(NSMutableArray<NSString *> *L)
{
    @synchronized (HidLock()) {
        [L addObject:@"\n==== 性能快照 ===="];
        [L addObject:ReadLimitsBlock()];
        [L addObject:@"\n-- 温度传感器 (HID 0xff00 usage5) --"];
        NSString *err = nil;
        NSArray<NSString *> *temps = HIDReadPage(@{@"PrimaryUsagePage": @0xff00, @"PrimaryUsage": @5}, 0xff00, 5, 15, &err);
        if (!temps) [L addObject:[NSString stringWithFormat:@"HID 温度读取失败: %@", err ?: @"?"]];
        else if (!temps.count) [L addObject:@"（无传感器/全为 NaN）"];
        else [L addObjectsFromArray:temps];

        [L addObject:@"\n-- 电源轨/充电 (HID 0xff08, usage2=A usage3=V) --"];
        err = nil;
        NSArray<NSString *> *rails = HIDReadPage(@{@"PrimaryUsagePage": @0xff08}, 0xff08, 0, 25, &err);
        if (!rails) [L addObject:[NSString stringWithFormat:@"HID 电源轨读取失败: %@", err ?: @"?"]];
        else if (!rails.count) [L addObject:@"（无电源轨传感器）"];
        else [L addObjectsFromArray:rails];

        [L addObject:@"\n-- 电池 / 适配器 (IOPS) --"];
        [L addObjectsFromArray:ReadPowerSources()];
        [L addObject:@"快照完成 ✓"];
    }
}

static void ProbeLines(NSMutableArray<NSString *> *L)
{
    [L addObject:@"\n==== IOReport 探测 ===="];
    [L addObjectsFromArray:IOReportProbe()];
    [L addObject:@"\n==== IORegistry 探测 (CLPC/PMGR/PMP) ===="];
    [L addObjectsFromArray:RegistryProbe()];
    [L addObject:@"\n---- 节点属性 ----"];
    [L addObjectsFromArray:RegistryDetail()];
}

static NSString *HexDump(NSData *d, uint64_t base)
{
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    const uint8_t *p = d.bytes;
    for (NSUInteger i = 0; i < d.length; i += 16) {
        NSMutableString *hs = [NSMutableString string];
        NSMutableString *as = [NSMutableString string];
        for (NSUInteger j = 0; j < 16; j++) {
            if (i + j < d.length) {
                uint8_t b = p[i + j];
                [hs appendFormat:@"%02x ", b];
                [as appendFormat:@"%c", (b >= 0x20 && b < 0x7f) ? b : '.'];
            } else { [hs appendString:@"   "]; [as appendString:@" "]; }
        }
        [lines addObject:[NSString stringWithFormat:@"%016llx  %@ %@", base + i, hs, as]];
    }
    return [lines componentsJoinedByString:@"\n"];
}


extern int proc_pid_rusage(int pid, int flavor, rusage_info_t *buffer);
static NSString *RUsageDelta(unsigned long ms)
{
    if (ms < 100) ms = 100;
    if (ms > 60000) ms = 60000;
    struct rusage_info_v6 a, b;
    memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
    errno = 0;
    int r1 = proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&a);
    int e1 = errno;
    usleep((useconds_t)(ms * 1000));
    errno = 0;
    int r2 = proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&b);
    int e2 = errno;
    if (r1 || r2) {
        return [NSString stringWithFormat:@"rusage V6 rc=%d/%d errno=%d/%d", r1, r2, e1, e2];
    }
    double dt = ms / 1000.0;
    uint64_t dc = b.ri_cycles - a.ri_cycles;
    uint64_t di = b.ri_instructions - a.ri_instructions;
    uint64_t de = b.ri_energy_nj - a.ri_energy_nj;
    uint64_t du = b.ri_user_time - a.ri_user_time;
    uint64_t ds = b.ri_system_time - a.ri_system_time;
    double mhz = (double)dc / dt / 1e6;
    double ipc = dc ? (double)di / (double)dc : 0;
    double watts = (double)de / dt / 1e9;
    return [NSString stringWithFormat:
        @"dt=%.3fs  dcycles=%llu  dinstr=%llu  IPC=%.3f\n"
        @"  → 平均频率 ≈ %.1f MHz（dcycles/dt）\n"
        @"  denergy=%llu nJ → %.3f W   duser=%.3fs dsys=%.3fs\n"
        @"  total: cycles=%llu instr=%llu energy_nj=%llu phys=%llu ptime_u=%llu ptime_s=%llu",
        dt, (unsigned long long)dc, (unsigned long long)di, ipc,
        mhz, (unsigned long long)de, watts,
        du / 1e9, ds / 1e9,
        (unsigned long long)b.ri_cycles, (unsigned long long)b.ri_instructions,
        (unsigned long long)b.ri_energy_nj, (unsigned long long)b.ri_phys_footprint,
        (unsigned long long)b.ri_user_ptime, (unsigned long long)b.ri_system_ptime];
}


static double gSpinEnd;
static void *SpinThread(void *arg)
{
    int qos = (int)(intptr_t)arg;
    if (qos > 0) pthread_set_qos_class_self_np((qos_class_t)qos, 0);
    uint64_t x = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(uintptr_t)pthread_self();
    while (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1e9 < gSpinEnd) {
        for (int i = 0; i < 50000; i++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            x += 0x2545F4914F6CDD1DULL;
        }
    }
    return (void *)(uintptr_t)x;
}

static NSString *SpinReport(unsigned long ms, int threads, int qos)
{
    if (ms < 100) ms = 100;
    if (ms > 120000) ms = 120000;
    if (threads < 1) threads = 1;
    if (threads > 16) threads = 16;
    struct rusage_info_v6 a, b;
    memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
    proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&a);
    gSpinEnd = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1e9 + ms / 1000.0;
    pthread_t th[8];
    for (int i = 0; i < threads; i++)
        pthread_create(&th[i], NULL, SpinThread, (void *)(intptr_t)qos);
    for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
    proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&b);
    double dt = ms / 1000.0;
    uint64_t dc = b.ri_cycles - a.ri_cycles;
    uint64_t di = b.ri_instructions - a.ri_instructions;
    uint64_t de = b.ri_energy_nj - a.ri_energy_nj;
    uint64_t du = b.ri_user_time - a.ri_user_time;
    uint64_t ds = b.ri_system_time - a.ri_system_time;
    double mhz_all = (double)dc / dt / 1e6;   // sum over all threads
    double mhz_per = mhz_all / threads;
    return [NSString stringWithFormat:
        @"spin threads=%d qos=%d ms=%lu\n"
        @"  dcycles=%llu → Σ MHz=%.1f → per-thread≈%.1f MHz\n"
        @"  dinstr=%llu IPC=%.2f  denergy=%llu nJ → %.2f W\n"
        @"  duser=%.3fs dsys=%.3fs → 每线程占 CPU %.1f%%",
        threads, qos, ms,
        (unsigned long long)dc, mhz_all, mhz_per,
        (unsigned long long)di, dc ? (double)di / dc : 0,
        (unsigned long long)de, (double)de / dt / 1e9,
        du / 1e9, ds / 1e9,
        (du + ds) / (double)ms / 1e4 * 100.0 / threads * threads / threads];
}


#pragma mark - Kernel memory helpers (chunked, retry, snapshot)

static NSMutableDictionary<NSString *, NSDictionary *> *SnapshotMap(void)
{
    static NSMutableDictionary *m;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ m = [NSMutableDictionary dictionary]; });
    return m;
}

static NSString *SnapFilePath(NSString *tag)
{
    if (!tag.length || tag.length > 64) return nil;
    NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:
        @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"] invertedSet];
    if ([tag rangeOfCharacterFromSet:bad].location != NSNotFound) return nil;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"snap_%@.bin", tag]];
}

// ---- bulk-session discipline ---------------------------------------------
// The bulk session retargets the host_vm_info64 data pointer.  A move to a
// HIGHER address uses an atomic max store; a move to a LOWER address goes
// through a transient zero and another process calling host_statistics64 in
// that instant dies with memmove(dst, NULL) -> kernel panic.  So: only ever
// move forward inside a session; when a lower address is needed, end the
// session and begin a fresh one (fresh baseline).  The session is also
// capped at 30 minutes / 262144 windows by Terminus, so renew it before that.
static int KRWReadRetry(uint64_t addr, void *out, size_t len);
static uint64_t gBulkCursor;          // last window start successfully read
static uint64_t gBulkStartedMs;       // mach ms of current session begin
static unsigned long gBulkWindows;    // windows consumed in this session
static int gBulkRestarts;

static uint64_t KRWNowMs(void)
{
    static mach_timebase_info_data_t tb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&tb); });
    return (uint64_t)(mach_absolute_time() * tb.numer / tb.denom / 1000000ULL);
}

static NSString *gBulkBlockMsg;   // set when a read was refused (needs manual /bulkreset)

// NOTE: on this device KRWCapabilityNoTargetZero is absent: any non-monotonic
// write (including bulk session end/begin) passes through a transient zero of
// the host_vm_info64 data pointer and can panic a host_statistics64 caller.
// Therefore we never renew automatically.  A backward request fails and the
// caller must issue /bulkreset explicitly (accepting that risk once).
static void KRWBulkResetExplicit(void)
{
    krw_kread_bulk_session_end();
    krw_kread_bulk_session_begin();
    gBulkCursor = 0;
    gBulkStartedMs = KRWNowMs();
    gBulkWindows = 0;
    gBulkRestarts++;
    gBulkBlockMsg = nil;
}

static int KRWSafeWindow(uint64_t win, uint8_t out16[16])
{
    // lara-f2 engine: the socket carrier is a plain kernel copy (no
    // host_statistics64 transient-zero window, no ANE "window" retarget).
    // The Terminus-era monotonic cursor guard is retired on this branch:
    // any address can be read in any order.
    int rc = KRWReadRetry(win, out16, 16);
    if (rc == KRWStatusOK) { gBulkCursor = win; gBulkWindows++; }
    return rc;
}

static int KRWReadRetry(uint64_t addr, void *out, size_t len)
{
    // Verified tier: lara-f2's ds_kread64_checked contract (8 attempts, two
    // identical reads) with the transient ANE backoff folded in.
    return krws_kreadbuf(addr, out, len);
}

// ---- /kfind 安全护栏（27.0.1 / 24A446 / t8120 kernelcache 段表） -------------
// 外 Mach-O + fileset 段表的页(0x4000)合并区间（未落地址）：整段 kernelcache =
// [0xfffffff007004000, 0xfffffff00af60000)。lara-f2 的实现是 socket-carrier
// 直接把 msg->data 指到目标地址再 recv：读未映射地址 = 内核 copy fault -> panic。
// 所以 /kfind 只允许扫这个区间内、单次 <= 1 MiB（返回 next 续扫）、每 2048 窗
// 睡 0.5 ms 节流。2026-12-30 用 66 MiB / 4.15M 窗的全段 /kfind 触发过一次 panic。
//
// 2026-12-30 #2：1 MiB 分块验证 —— [0x7004000, 0xaa04000) 全段可读（58 块
// windows=65536/hits=0）；扫到 0xaa04000（__TEXT_BOOT_EXEC 0x8000 起，紧跟
// __PRELINK_INFO 0xaa0c000..0xac48000）→ panic。boot-only 段在运行期没映射。
// → 白名单上界收到 0xaa04000。之后的 __DATA_SPTM / __DATA 等不在 /kfind 白名单
//   里（要读用 /kread，地址只取静态分析给出的确定值）。
#define PS_KC_UNSLID_LO 0xfffffff007004000ULL
#define PS_KC_UNSLID_HI 0xfffffff00aa04000ULL
#define PS_KFIND_MAX_LEN (1ULL << 20)

static BOOL PSKnownKcRange(uint64_t addr, uint64_t len)
{
    uint64_t slide = krw_info().kernelSlide;
    if (addr < slide) return NO;
    uint64_t a = addr - slide;
    if (a < PS_KC_UNSLID_LO) return NO;
    if (len == 0 || len > (PS_KC_UNSLID_HI - PS_KC_UNSLID_LO)) return NO;
    return a <= (PS_KC_UNSLID_HI - len);
}

static int KRWWriteRetry(uint64_t addr, const void *in, size_t len)
{
    // Verified tier: lara-f2's ds_kwrite64_checked contract (readback plus
    // restore-on-failure). A failed word never stays half-written.
    return krws_kwritebuf(addr, in, len);
}

// Reads len bytes at addr in 16-byte aligned windows (chunk size matches the
// bulk window and the primitive alignment); fills `doneOut` with bytes read.
static NSData *KRWChunkRead(uint64_t addr, size_t len, size_t *doneOut, NSString **errOut)
{
    NSMutableData *out = [NSMutableData dataWithLength:len];
    size_t done = 0;
    uint64_t cur = addr & ~0xFULL;
    size_t skip = (size_t)(addr - cur);
    NSString *err = nil;
    while (done < len) {
        uint8_t win[16];
        memset(win, 0, sizeof win);
        int rc = KRWSafeWindow(cur, win);
        if (rc != KRWStatusOK) {
            err = [NSString stringWithFormat:@"read 0x%llx rc=%d %@", cur, rc, krw_last_error() ?: @""];
            break;
        }
        size_t take = MIN((size_t)16 - skip, len - done);
        memcpy((uint8_t *)out.mutableBytes + done, win + skip, take);
        done += take;
        cur += 16;
        skip = 0;
    }
    if (doneOut) *doneOut = done;
    if (errOut) *errOut = err;
    return [out subdataWithRange:NSMakeRange(0, done)];
}

// Read-modify-write 16-byte windows; verify by reading back after each write.
static BOOL KRWChunkWrite(uint64_t addr, NSData *data, size_t *doneOut, NSString **detailOut)
{
    size_t len = data.length;
    const uint8_t *src = data.bytes;
    size_t done = 0;
    uint64_t cur = addr & ~0xFULL;
    size_t skip = (size_t)(addr - cur);
    while (done < len) {
        uint8_t win[16];
        memset(win, 0, sizeof win);
        int rc = KRWReadRetry(cur, win, 16);
        if (rc != KRWStatusOK) {
            if (detailOut) *detailOut = [NSString stringWithFormat:@"读窗口 0x%llx rc=%d %@", cur, rc, krw_last_error() ?: @""];
            if (doneOut) *doneOut = done;
            return NO;
        }
        size_t take = MIN((size_t)16 - skip, len - done);
        memcpy(win + skip, src + done, take);
        rc = KRWWriteRetry(cur, win, 16);
        if (rc != KRWStatusOK) {
            if (detailOut) *detailOut = [NSString stringWithFormat:@"写窗口 0x%llx rc=%d %@", cur, rc, krw_last_error() ?: @""];
            if (doneOut) *doneOut = done;
            return NO;
        }
        uint8_t back[16];
        memset(back, 0, sizeof back);
        rc = KRWReadRetry(cur, back, 16);
        if (rc != KRWStatusOK || memcmp(back, win, 16) != 0) {
            if (detailOut) *detailOut = [NSString stringWithFormat:@"回读不符 0x%llx rc=%d", cur, rc];
            if (doneOut) *doneOut = done;
            return NO;
        }
        done += take;
        cur += 16;
        skip = 0;
    }
    if (doneOut) *doneOut = done;
    return YES;
}

#pragma mark - Font / VFS helpers (lara vfs_overwritefile port, lara-f2 offsets)

// iOS 27 wide-VA pointers carry an MTE tag byte in the top 8 bits (e.g. 0xbb...);
// normalize = low 39 bits with sign extension (lara_profile_normalize_ptr).
static uint64_t PFNorm(uint64_t raw)
{
    uint64_t v = raw & ((1ULL << 39) - 1);
    if (v & (1ULL << 38)) v |= ~((1ULL << 39) - 1);
    return v;
}

static BOOL PFRead64(uint64_t a, uint64_t *out)
{
    uint64_t v = 0;
    if (krw_kreadbuf(a, &v, 8) != KRWStatusOK) return NO;
    if (out) *out = v;
    return YES;
}

static BOOL PFRead32(uint64_t a, uint32_t *out)
{
    uint32_t v = 0;
    if (krw_kreadbuf(a, &v, 4) != KRWStatusOK) return NO;
    if (out) *out = v;
    return YES;
}

static BOOL PFFindSelfProc(uint64_t *outProc, int *outTries)
{
    KRWProcessLayout l; memset(&l, 0, sizeof l);
    if (!krw_process_layout(&l)) return NO;
    uint64_t slide = krw_info().kernelSlide;
    uint64_t p = 0;
    if (!PFRead64(l.allproc + slide, &p)) return NO;
    int self = getpid(), n = 0;
    while (p && n < 2000) {
        int32_t pid = 0;
        if (krw_kreadbuf(p + l.procPidOffset, &pid, 4) != KRWStatusOK) break;
        n++;
        if (pid == self) { if (outProc) *outProc = p; if (outTries) *outTries = n; return YES; }
        uint64_t nxt = 0;
        if (!PFRead64(p, &nxt)) break;
        if (nxt == p) break;
        p = nxt;
    }
    if (outTries) *outTries = n;
    return NO;
}

// Find vm_map_entry covering `uaddr` in our own vm_map (lara findvmmapentry).
static uint64_t PFFindEntry(uint64_t uaddr, uint64_t *outVm, uint64_t *outStart, uint64_t *outEnd)
{
    uint64_t proc = 0; int tries = 0;
    if (!PFFindSelfProc(&proc, &tries)) return 0;
    uint64_t ro = 0;
    if (!PFRead64(proc + 0x18, &ro)) return 0;
    ro = PFNorm(ro);
    uint64_t task = 0;
    if (!PFRead64(ro + 0x08, &task)) return 0;
    task = PFNorm(task);
    uint64_t vm = 0;
    if (!PFRead64(task + 0x28, &vm)) return 0;
    vm = PFNorm(vm);
    if (outVm) *outVm = vm;
    uint64_t heads[2] = {0, 0};
    PFRead64(vm + 0x00, &heads[0]);
    PFRead64(vm + 0x08, &heads[1]);
    for (int k = 0; k < 2; k++) {
        uint64_t e = PFNorm(heads[k]);
        for (int i = 0; i < 20000 && e; i++) {
            uint64_t nxt = 0, st = 0, en = 0;
            if (!PFRead64(e + 0x08, &nxt) || !PFRead64(e + 0x10, &st) || !PFRead64(e + 0x18, &en)) break;
            if (uaddr >= st && uaddr < en) {
                if (outStart) *outStart = st;
                if (outEnd) *outEnd = en;
                return e;
            }
            nxt = PFNorm(nxt);
            if (!nxt || nxt == e) break;
            e = nxt;
        }
    }
    return 0;
}

// Minimal HTTP GET over 127.0.0.1 (no ATS in the way).
static NSData *PFHTTPFetch(NSString *urlstr)
{
    NSURL *u = [NSURL URLWithString:urlstr];
    if (!u || !u.host) return nil;
    NSString *host = u.host;
    int port = u.port ? u.port.intValue : 80;
    NSString *path = u.path.length ? u.path : @"/";
    if (u.query) path = [path stringByAppendingFormat:@"?%@", u.query];
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return nil;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = inet_addr(host.UTF8String);
    if (a.sin_addr.s_addr == INADDR_NONE) { close(fd); return nil; }
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return nil; }
    NSString *req = [NSString stringWithFormat:
        @"GET %@ HTTP/1.0\r\nHost: %@\r\nUser-Agent: PerfScope\r\n\r\n", path, host];
    if (send(fd, req.UTF8String, req.length, 0) < 0) { close(fd); return nil; }
    NSMutableData *buf = [NSMutableData data];
    uint8_t tmp[65536];
    ssize_t n;
    while ((n = recv(fd, tmp, sizeof tmp, 0)) > 0) [buf appendBytes:tmp length:(NSUInteger)n];
    close(fd);
    NSData *all = buf;
    const uint8_t *b = all.bytes;
    NSUInteger hl = 4;
    for (NSUInteger i = 0; i + 3 < all.length; i++)
        if (b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n') { hl = i + 4; break; }
    if (all.length < hl) return nil;
    return [all subdataWithRange:NSMakeRange(hl, all.length - hl)];
}

// ---- font VFS overwrite v16: split ops (no kernel reads in app; iSH drives) ----
static int gFontFd = -1;
static void *gFontMap = MAP_FAILED;
static off_t gFontSize = 0;

static void PFFontClose(void)
{
    if (gFontMap != MAP_FAILED && gFontSize > 0) munmap(gFontMap, (size_t)gFontSize);
    gFontMap = MAP_FAILED;
    if (gFontFd >= 0) close(gFontFd);
    gFontFd = -1;
    gFontSize = 0;
}

static NSString *PFFontOp2(NSString *op, NSDictionary<NSString *, NSString *> *q)
{
    NSString *path = @"/System/Library/Fonts/Core/SFUI.ttf";
    NSMutableString *o = [NSMutableString string];

    if ([op isEqualToString:@"status"]) {
        int fd = open(path.UTF8String, O_RDONLY);
        if (fd < 0) return [NSString stringWithFormat:@"open %@ errno=%d %s", path, errno, strerror(errno)];
        off_t sz = lseek(fd, 0, SEEK_END);
        close(fd);
        return [NSString stringWithFormat:@"font %@ size=%lld (0x%llx)", path, (long long)sz, (unsigned long long)sz];
    }
    if ([op isEqualToString:@"mmap"]) {
        PFFontClose();
        gFontFd = open(path.UTF8String, O_RDONLY);
        if (gFontFd < 0) return [NSString stringWithFormat:@"open errno=%d %s", errno, strerror(errno)];
        gFontSize = lseek(gFontFd, 0, SEEK_END);
        gFontMap = mmap((void *)0x100000000ULL, (size_t)gFontSize, PROT_READ, MAP_SHARED, gFontFd, 0);
        if (gFontMap == MAP_FAILED) {
            int e = errno; PFFontClose();
            return [NSString stringWithFormat:@"mmap errno=%d %s", e, strerror(e)];
        }
        return [NSString stringWithFormat:@"mmap ok ptr=0x%llx size=%lld (0x%llx)",
                (unsigned long long)(uintptr_t)gFontMap, (long long)gFontSize, (unsigned long long)gFontSize];
    }
    if ([op isEqualToString:@"patch"]) {
        if (gFontMap == MAP_FAILED) return @"call /font?op=mmap first";
        uint64_t e = strtoull((q[@"entry"] ?: @"0").UTF8String, NULL, 0);
        uint32_t nf = (uint32_t)strtoul((q[@"flags"] ?: @"0").UTF8String, NULL, 0);
        if (!e || !nf) return @"usage: /font?op=patch&entry=0x...&flags=0x...";
        uint32_t old = 0;
        int r0 = krw_kreadbuf(e + 0x38, &old, 4);
        int wrc = krw_kwritebuf(e + 0x38, &nf, 4);
        uint32_t chk = 0;
        int r1 = krw_kreadbuf(e + 0x38, &chk, 4);
        return [NSString stringWithFormat:@"patch entry=0x%llx flags 0x%x -> 0x%x (r0=%d wrc=%d readback=0x%x r1=%d) %@",
                e, old, nf, r0, wrc, chk, r1, (wrc == KRWStatusOK && chk == nf) ? @"✓" : @"✗"];
    }
    if ([op isEqualToString:@"copy"]) {
        if (gFontMap == MAP_FAILED) return @"call /font?op=mmap first";
        NSString *url = q[@"url"];
        NSData *font = url.length ? PFHTTPFetch(url) : nil;
        if (!font || !font.length) return @"font fetch failed";
        if ((off_t)font.length > gFontSize)
            return [NSString stringWithFormat:@"font %lu > SFUI.ttf %lld — refuse", (unsigned long)font.length, (long long)gFontSize];
        memcpy(gFontMap, font.bytes, font.length);
        if ((size_t)gFontSize > font.length)
            memset((uint8_t *)gFontMap + font.length, 0, (size_t)gFontSize - font.length);
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter] postNotificationName:@"PFFontCopied" object:nil];
        });
        uint8_t head[16]; memcpy(head, gFontMap, 16);
        NSMutableString *hh = [NSMutableString string];
        for (int i = 0; i < 16; i++) [hh appendFormat:@"%02x", head[i]];
        return [NSString stringWithFormat:@"copy ok bytes=%lu zero_tail=%lld head16=%@",
                (unsigned long)font.length, (long long)(gFontSize - (off_t)font.length), hh];
    }
    if ([op isEqualToString:@"unmap"]) { PFFontClose(); return @"unmapped"; }
    if ([op isEqualToString:@"verify"]) {
        int fd = open(path.UTF8String, O_RDONLY);
        if (fd < 0) return [NSString stringWithFormat:@"open errno=%d", errno];
        uint8_t b[32]; memset(b, 0, sizeof b);
        ssize_t n = pread(fd, b, 32, 0);
        close(fd);
        NSMutableString *h = [NSMutableString string];
        for (int i = 0; i < (n > 0 ? n : 0) && i < 32; i++) [h appendFormat:@"%02x", b[i]];
        return [NSString stringWithFormat:@"verify n=%zd head32=%@", n, h];
    }
    return @"ops: status | mmap | patch&entry=&flags= | copy&url= | unmap | verify";
}

static NSString *TryRespring(void)
{
    void *h = dlopen("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices", RTLD_NOW);
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices", RTLD_NOW);
    Class action = NSClassFromString(@"SBSRelaunchAction");
    Class service = NSClassFromString(@"FBSSystemService");
    if (!action || !service) return [NSString stringWithFormat:@"respring: classes missing action=%p service=%p", action, service];
    SEL mk = NSSelectorFromString(@"actionWithReason:options:targetURL:");
    if (![action respondsToSelector:mk]) return @"respring: SBSRelaunchAction selector missing";
    id (*fn)(Class, SEL, NSString *, NSDictionary *, NSURL *) = (id (*)(Class, SEL, NSString *, NSDictionary *, NSURL *))(void *)objc_msgSend;
    id act = fn(action, mk, @"respring", @{}, nil);
    if (!act) return @"respring: action nil";
    id svc = fn(service, NSSelectorFromString(@"sharedService"), NULL, NULL, NULL);
    if (!svc) return @"respring: no sharedService";
    SEL send = NSSelectorFromString(@"sendActions:");
    SEL send2 = NSSelectorFromString(@"sendActions:withResult:");
    if ([svc respondsToSelector:send]) {
        fn(svc, send, @[act], NULL, NULL);
        return @"respring: sendActions sent";
    }
    if ([svc respondsToSelector:send2]) {
        fn(svc, send2, @[act], NULL, NULL);
        return @"respring: sendActions:withResult: sent";
    }
    return @"respring: sendActions selector missing";
}


#pragma mark - View controller

@interface PerfScopeViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UIButton *krwInitButton;
@property(nonatomic) UIButton *snapButton;
@property(nonatomic) UIButton *probeButton;
@property(nonatomic) BOOL busy;
@property(nonatomic) BOOL krwReady;
@property(nonatomic) BOOL tokensReady;
@property(nonatomic) int httpFd;
@property(nonatomic) dispatch_source_t httpSrc;
@property(nonatomic) dispatch_queue_t httpQueue;
@property(nonatomic) BOOL writeArmed;
@property(nonatomic) BOOL bulkReady;
@property(nonatomic) NSMutableArray<NSString *> *inbox;
@property(nonatomic) NSLock *logLock;
@property(nonatomic) UILabel *status;
@property(nonatomic) NSTimer *pumpTimer;
@property(nonatomic) NSUInteger hb;
@end

// 持久 IOConnect 连接（/ioopen 开，/iocall?ci=N 用，/ioclose 关）
static uint32_t gIOConns[8];
static int gIOConnCount = 0;

// /raceret: concurrent race -- thread A loops sel8/sel9 (UAT map/unmap -> uat_retype_in/out),
// thread B KRWChunkWrite()s at the target leaf VA. hit = write lands; miss = permission fault -> panic.
static volatile int gRaceStop = 0;
static volatile uint64_t gRaceMaps = 0, gRaceWrites = 0, gRaceHits = 0;
static uint64_t gRaceAddr = 0, gRaceGva = 0;
static uint32_t gRaceConn = 0;
static int (*gRaceCallFn)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                          uint64_t *, uint32_t *, void *, size_t *) = NULL;

static void *RaceMapThread(void *arg)
{
    uint32_t iters = (uint32_t)(uintptr_t)arg;
    uint8_t sin[0x100];
    uint8_t sout[0x1000];
    for (uint32_t i = 0; i < iters && !gRaceStop; i++) {
        memset(sin, 0, sizeof sin);
        *(uint64_t *)(sin + 0x48) = 0x4000;
        *(uint64_t *)(sin + 0x20) = gRaceGva;
        *(uint64_t *)(sin + 0x28) = 0x4000;
        size_t so = sizeof sout;
        int kr = gRaceCallFn ? gRaceCallFn(gRaceConn, 8, NULL, 0, sin, sizeof sin, NULL, NULL, sout, &so) : -1;
        if (kr == 0) {
            uint32_t rid = *(uint32_t *)(sout + 0x24);
            if (rid) {
                uint64_t sc = rid;
                gRaceCallFn(gRaceConn, 9, &sc, 1, NULL, 0, NULL, NULL, NULL, NULL);
            }
        }
        __sync_fetch_and_add(&gRaceMaps, 1);
    }
    gRaceStop = 1;
    return NULL;
}

static void *RaceWriteThread(void *arg)
{
    uint8_t z[8] = {0};
    NSData *d = [NSData dataWithBytes:z length:8];
    while (!gRaceStop) {
        size_t done = 0;
        NSString *det = nil;
        BOOL ok = KRWChunkWrite(gRaceAddr, d, &done, &det);
        __sync_fetch_and_add(&gRaceWrites, 1);
        if (ok) __sync_fetch_and_add(&gRaceHits, 1);
    }
    return NULL;
}

// /gpublit 实验用的常驻 Metal 对象（显存 buffer + 队列）
static id gMetalDev = nil;
static id gMetalQueue = nil;
static id gMetalSrc = nil;
static id gMetalDst = nil;
static size_t gMetalLen = 0;

// /racermet: churn source = Metal buffer alloc/release (this is the path that actually touches UAT state),
// race writer = KRWChunkWrite at the target VA (a PA-form page folded through /ptov).
static size_t gRaceLen = 0x8000;

static void *RaceMetalThread(void *arg)
{
    uint32_t iters = (uint32_t)(uintptr_t)arg;
    SEL selNew = NSSelectorFromString(@"newBufferWithLength:options:");
    SEL selRel = NSSelectorFromString(@"release");
    id (*msgNew)(id, SEL, size_t, unsigned long) = (id (*)(id, SEL, size_t, unsigned long))(void *)objc_msgSend;
    void (*msgRel)(id, SEL) = (void (*)(id, SEL))(void *)objc_msgSend;
    for (uint32_t i = 0; i < iters && !gRaceStop; i++) {
        id buf = gMetalDev ? msgNew(gMetalDev, selNew, gRaceLen, 0) : nil;
        if (buf) msgRel(buf, selRel);
        __sync_fetch_and_add(&gRaceMaps, 1);
    }
    gRaceStop = 1;
    return NULL;
}

@implementation PerfScopeViewController

- (NSString *)header
{
    return [NSString stringWithFormat:
        @"PerfScope  %@ / iOS %@\nA16 T8120 · Terminus krw · read-only phase 1\n\n",
        SysVal("hw.machine"), SysVal("kern.osversion")];
}

- (UIButton *)mkButton:(NSString *)title sel:(SEL)sel
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    b.backgroundColor = UIColor.whiteColor;
    b.tintColor = UIColor.blackColor;
    b.titleLabel.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightSemibold];
    [b setTitle:title forState:UIControlStateNormal];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.text = [self header];
    self.inbox = [NSMutableArray array];
    self.logLock = [NSLock new];

    // lifecycle: restore the lara socket carrier before iOS can SIGKILL us
    // (app-switcher force quit) — otherwise closing the carrier socket hits
    // sbflush() with a wedged socket buffer and panics the whole device.
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    [nc addObserver:self selector:@selector(appWillResignActive) name:UIApplicationWillResignActiveNotification object:nil];
    [nc addObserver:self selector:@selector(appDidEnterBackground) name:UIApplicationDidEnterBackgroundNotification object:nil];
    [nc addObserver:self selector:@selector(appWillTerminate) name:UIApplicationWillTerminateNotification object:nil];

    self.krwInitButton = [self mkButton:@"① 初始化内核 (Terminus krw)" sel:@selector(tapInit)];
    self.snapButton = [self mkButton:@"② 读取性能快照（温度/电压/电流/电池/限频）" sel:@selector(tapSnap)];
    self.probeButton = [self mkButton:@"③ IOReport / CLPC·PMGR 探测" sel:@selector(tapProbe)];

    self.status = [UILabel new];
    self.status.translatesAutoresizingMaskIntoConstraints = NO;
    self.status.textColor = [UIColor colorWithWhite:0.65 alpha:1];
    self.status.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    self.status.text = @"main活 0 · busy=0 · krw=0";
    for (UIView *v in @[self.output, self.status, self.krwInitButton, self.snapButton, self.probeButton]) [self.view addSubview:v];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:10],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-10],
        [self.output.bottomAnchor constraintEqualToAnchor:self.status.topAnchor],
        [self.status.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.status.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.status.bottomAnchor constraintEqualToAnchor:self.krwInitButton.topAnchor constant:-4],
        [self.status.heightAnchor constraintEqualToConstant:14],
        [self.krwInitButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.krwInitButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.krwInitButton.bottomAnchor constraintEqualToAnchor:self.snapButton.topAnchor constant:-6],
        [self.krwInitButton.heightAnchor constraintEqualToConstant:40],
        [self.snapButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.snapButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.snapButton.bottomAnchor constraintEqualToAnchor:self.probeButton.topAnchor constant:-6],
        [self.snapButton.heightAnchor constraintEqualToConstant:40],
        [self.probeButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.probeButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.probeButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-8],
        [self.probeButton.heightAnchor constraintEqualToConstant:40],
    ]];
    self.pumpTimer = [NSTimer scheduledTimerWithTimeInterval:0.2 target:self selector:@selector(pump) userInfo:nil repeats:YES];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(fontCopied:) name:@"PFFontCopied" object:nil];
    [self startHTTP];
}

#pragma mark logging (lock-protected inbox + 0.2s main-thread pump)

- (void)log:(NSString *)line
{
    if (!line.length) return;
    [self.logLock lock];
    [self.inbox addObject:line];
    [self.logLock unlock];
}

- (void)pump
{
    NSArray<NSString *> *batch = nil;
    [self.logLock lock];
    if (self.inbox.count) {
        batch = [self.inbox copy];
        [self.inbox removeAllObjects];
    }
    [self.logLock unlock];
    if (batch.count) {
        self.output.text = [self.output.text stringByAppendingFormat:@"%@\n",
                            [batch componentsJoinedByString:@"\n"]];
        [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
    }
    self.hb++;
    self.status.text = [NSString stringWithFormat:@"main活 %lu · busy=%d · krw=%d · inbox=%lu",
                        (unsigned long)self.hb, self.busy ? 1 : 0, self.krwReady ? 1 : 0,
                        (unsigned long)batch.count];
}

- (void)updateButtons
{
    BOOL en = !self.busy;
    self.krwInitButton.enabled = en;
    self.snapButton.enabled = en;
    self.probeButton.enabled = en;
}

- (void)runBlock:(void (^)(void))body
{
    if (self.busy) return;
    self.busy = YES;
    [self updateButtons];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        body();
        dispatch_async(dispatch_get_main_queue(), ^{
            self.busy = NO;
            [self updateButtons];
            [self log:@"[runBlock 结束]"];
        });
    });
}

- (void)fontCopied:(NSNotification *)n
{
    (void)n;
    self.output.font = [UIFont systemFontOfSize:13];
    [self log:@"[font] copy done — 日志文字改用系统字体渲染（若字形仍是旧字体，需要 respring）"];
}

#pragma mark krw session

- (BOOL)ensureKrw
{
    if (self.krwReady) return YES;
    [self log:@"== 初始化内核读写 (Terminus / ANE carrier) =="];
    krw_log_block_t logger = ^(NSString *line) { [self log:line]; };
    int st = krw_init(logger);
    if (st == KRWStatusSlideStaged) {
        [self log:@"KASLR slide 已缓存，再次 init"];
        st = krw_init(logger);
    }
    if (st != KRWStatusOK) {
        [self log:[NSString stringWithFormat:@"krw_init 失败: %@", krw_last_error() ?: @"?"]];
        return NO;
    }
    KRWInfo info = krw_info();
    [self log:[NSString stringWithFormat:@"kernel base=0x%llx slide=0x%llx cap=0x%llx",
               info.kernelBase, info.kernelSlide, info.capabilities]];
    [self log:@"自检 (read/write/restore)…"];
    int ps = krw_run_probe();
    if (ps != KRWStatusOK) {
        [self log:[NSString stringWithFormat:@"krw_run_probe 失败: %@", krw_last_error() ?: @"?"]];
        return NO;
    }
    [self log:@"自检 PASS ✓"];

    // demonstrate kernel read via process layout
    KRWProcessLayout layout = {0};
    if (krw_process_layout(&layout)) {
        uint64_t v = 0;
        int rr = krw_kreadbuf(layout.allproc + info.kernelSlide, &v, sizeof v);
        [self log:[NSString stringWithFormat:@"process layout: allproc=0x%llx pidOff=0x%x roOff=0x%x credOff=0x%x | allproc[0] read rc=%d val=0x%llx",
                   layout.allproc, layout.procPidOffset, layout.procROOffset, layout.procROCredOffset, rr, v]];
    } else {
        [self log:@"krw_process_layout 不可用"];
    }

    // sandbox wide tokens (same set as ThermalCtl)
    NSArray<NSString *> *paths = @[@"/", @"/private/var", @"/var/db", @"/Library", @"/System/Library"];
    NSString *failure = nil;
    NSDictionary<NSString *, NSString *> *tokens = krw_sandbox_issue_tokens(paths, NULL, &failure);
    if (tokens.count) {
        for (NSString *p in paths) {
            NSString *tok = tokens[p];
            if (!tok) continue;
            int64_t h = sandbox_extension_consume(tok.UTF8String);
            [self log:[NSString stringWithFormat:@"sandbox %@ handle=%lld", p, h]];
        }
        self.tokensReady = YES;
    } else {
        [self log:[NSString stringWithFormat:@"sandbox token 获取失败: %@", failure ?: @"?"]];
    }
    self.krwReady = YES;
    // Always open the bulk read session right after init: on this device the
    // non-bulk read path (cleanReadAtAddress) writes the host_vm_info64 relay
    // pointer through a zero+max sequence and has crashed (memmove NULL) when
    // used. The bulk session keeps reads monotonic and fast.
    int brc = krw_kread_bulk_session_begin();
    self.bulkReady = (brc == KRWStatusOK);
    [self log:[NSString stringWithFormat:@"bulk_session_begin rc=%d %@", brc, self.bulkReady ? @"✓" : (krw_last_error() ?: @"")]];
    return YES;
}

#pragma mark buttons

- (void)tapInit
{
    [self runBlock:^{ [self ensureKrw]; }];
}

- (void)tapSnap
{
    [self runBlock:^{
        NSMutableArray<NSString *> *L = [NSMutableArray array];
        SnapLines(L);
        for (NSString *l in L) [self log:l];
    }];
}

- (void)tapProbe
{
    [self runBlock:^{
        NSMutableArray<NSString *> *L = [NSMutableArray array];
        ProbeLines(L);
        for (NSString *l in L) [self log:l];
    }];
}

#pragma mark - HTTP control (127.0.0.1:8901)

- (void)startHTTP
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { [self log:@"HTTP: socket 失败"]; return; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(8901);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) {
        [self log:[NSString stringWithFormat:@"HTTP: bind 0.0.0.0:8901 失败 errno=%d %s", errno, strerror(errno)]];
        close(fd);
        return;
    }
    self.httpFd = fd;
    dispatch_queue_t hq = dispatch_queue_create("perfscope.http", DISPATCH_QUEUE_SERIAL);
    self.httpQueue = hq;
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0,
                                                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
    self.httpSrc = src;
    __weak PerfScopeViewController *weakSelf = self;
    dispatch_source_set_event_handler(src, ^{
        PerfScopeViewController *me = weakSelf;
        if (!me) return;
        int c = accept(me.httpFd, NULL, NULL);
        if (c >= 0) dispatch_async(hq, ^{ [me handleClient:c]; });
    });
    dispatch_resume(src);
    [self log:@"HTTP 控制已监听 http://0.0.0.0:8901/ （本机 127.0.0.1:8901，局域网用本机 Wi-Fi IP:8901）"];
}

- (void)handleClient:(int)fd
{
    char buf[8192];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    if (r <= 0) { close(fd); return; }
    buf[r] = 0;
    NSString *req = [NSString stringWithUTF8String:buf] ?: @"";
    NSString *first = [[req componentsSeparatedByString:@"\r\n"] firstObject] ?: @"";
    NSArray<NSString *> *sp = [first componentsSeparatedByString:@" "];
    NSString *target = sp.count >= 2 ? sp[1] : @"/";
    NSRange qm = [target rangeOfString:@"?"];
    NSString *path = qm.location == NSNotFound ? target : [target substringToIndex:qm.location];
    NSMutableDictionary<NSString *, NSString *> *qargs = [NSMutableDictionary dictionary];
    if (qm.location != NSNotFound) {
        NSString *qs = [target substringFromIndex:qm.location + 1];
        for (NSString *kv in [qs componentsSeparatedByString:@"&"]) {
            NSRange eq = [kv rangeOfString:@"="];
            if (eq.location == NSNotFound) { if (kv.length) qargs[kv] = @""; continue; }
            NSString *k = [kv substringToIndex:eq.location];
            NSString *v = [kv substringFromIndex:eq.location + 1];
            NSString *dk = [k stringByRemovingPercentEncoding] ?: k;
            NSString *dv = [v stringByRemovingPercentEncoding] ?: v;
            qargs[dk] = dv;
        }
    }
    NSString *body = [self route:path args:qargs];
    NSData *bd = [body dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    NSString *hdr = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
        @"Content-Length: %lu\r\nConnection: close\r\n\r\n", (unsigned long)bd.length];
    NSData *hd = [hdr dataUsingEncoding:NSUTF8StringEncoding];
    write(fd, hd.bytes, hd.length);
    const uint8_t *p = bd.bytes; size_t left = bd.length;
    while (left > 0) { ssize_t w = write(fd, p, left); if (w <= 0) break; p += w; left -= (size_t)w; }
    close(fd);
}

- (NSString *)route:(NSString *)path args:(NSDictionary<NSString *, NSString *> *)q
{
    if ([path isEqualToString:@"/ping"]) return @"pong";
    if ([path isEqualToString:@"/safemap"]) {
        uint64_t slide = self.krwReady ? krw_info().kernelSlide : 0;
        return [NSString stringWithFormat:
                @"kernelcache known-mapped (unslid): 0x%llx..0x%llx\nslid: 0x%llx..0x%llx\n/kfind: len<=%llu, pacing=1/2048 windows (0.5ms), returns next= cursor\n",
                PS_KC_UNSLID_LO, PS_KC_UNSLID_HI,
                PS_KC_UNSLID_LO + slide, PS_KC_UNSLID_HI + slide,
                (unsigned long long)PS_KFIND_MAX_LEN];
    }
    if ([path isEqualToString:@"/smartio"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        return PSCaptureSmartIOProbe();
    }
    if ([path isEqualToString:@"/ptov"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        NSString *vs = q[@"pa"];
        if (vs.length) {
            uint64_t pa = strtoull(vs.UTF8String, NULL, 0);
            uint64_t va = krw_ptov_pub(pa);
            return [NSString stringWithFormat:@"ptov pa=0x%llx -> va=0x%llx", pa, va];
        }
        uint64_t pas[16], vas[16]; uint32_t pgs[16];
        int n = krw_ptov_dump_pub(pas, vas, pgs, 16);
        NSMutableString *o = [NSMutableString stringWithFormat:@"ptov entries=%d (count=%d)\n", n, krw_ptov_count_pub()];
        for (int i = 0; i < n; i++)
            [o appendFormat:@"  [%d] pa=0x%llx va=0x%llx pages=0x%x span=0x%llx\n", i, pas[i], vas[i], pgs[i], (unsigned long long)pgs[i] << 14];
        return o;
    }
    if ([path isEqualToString:@"/iogpu"]) {
        // UAT 路径的用户态入口探针：IOGPU / AGX user client 能否 IOServiceOpen（只读、无副作用）
        void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        if (!iok) return @"IOKit dlopen failed";
        CFMutableDictionaryRef (*matching)(const char *) = dlsym(iok, "IOServiceMatching");
        kern_return_t (*getServices)(mach_port_t, CFDictionaryRef, uint32_t *) = dlsym(iok, "IOServiceGetMatchingServices");
        uint32_t (*nextObj)(uint32_t) = dlsym(iok, "IOIteratorNext");
        kern_return_t (*openSvc)(uint32_t, mach_port_t, uint32_t, uint32_t *) = dlsym(iok, "IOServiceOpen");
        kern_return_t (*closeSvc)(uint32_t) = dlsym(iok, "IOServiceClose");
        void (*release)(uint32_t) = dlsym(iok, "IOObjectRelease");
        if (!matching || !getServices || !nextObj || !openSvc || !closeSvc || !release) return @"IOKit symbols missing";
        kern_return_t (*callMethod)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                                    uint64_t *, uint32_t *, void *, size_t *) = dlsym(iok, "IOConnectCallMethod");
        NSMutableString *o = [NSMutableString stringWithString:@"iogpu probe\n"];
        const char *classes[] = {"IOGPU", "AGXAcceleratorG15P", "AGXAccelerator", "IOGPUDevice"};
        for (int ci = 0; ci < 4; ci++) {
            uint32_t it = 0;
            kern_return_t kr = getServices(0, matching(classes[ci]), &it);
            if (kr != 0 || !it) { [o appendFormat:@"  %s: getServices kr=%d\n", classes[ci], kr]; continue; }
            uint32_t svc; int n = 0;
            while ((svc = nextObj(it)) != 0 && n < 6) {
                [o appendFormat:@"  %s: svc=0x%x", classes[ci], svc];
                for (uint32_t type = 0; type < 4; type++) {
                    uint32_t conn = 0;
                    kern_return_t orr = openSvc(svc, mach_task_self(), type, &conn);
                    [o appendFormat:@" | type%u:kr=%d%s", type, orr, orr == 0 ? " OK" : ""];
                    if (orr == 0) {
                        if (callMethod && type == 1 && ci == 0) {
                            // 只读 selector 2..5（IOGPUDeviceUserClient），输出缓冲按 A2/rowanwang67 的尺寸
                            static const size_t outsz[6] = {0, 0, 536, 8, 32, 16};
                            for (uint32_t sel = 2; sel <= 5; sel++) {
                                uint8_t obuf[600]; memset(obuf, 0, sizeof obuf);
                                size_t osz = outsz[sel];
                                kern_return_t ck = callMethod(conn, sel, NULL, 0, NULL, 0, NULL, NULL, obuf, &osz);
                                [o appendFormat:@" | sel%u:kr=%d", sel, ck];
                                if (ck != 0) {
                                    uint64_t so[8]; memset(so, 0, sizeof so); uint32_t soc = 8;
                                    ck = callMethod(conn, sel, NULL, 0, NULL, 0, so, &soc, NULL, NULL);
                                    [o appendFormat:@"(scalar:%d)", ck];
                                }
                            }
                            // sel6 s_new_command_queue（0x410 零初始化 structIn → 16B structOut 取 queue id）→ sel7 删除
                            // 2026-12-30 实测：0x408 被拒(0xE00002C2)，0x410 通过 → [obj+0x270]=0x410
                            uint8_t sin[0x410]; memset(sin, 0, sizeof sin);
                            uint8_t sout[16]; memset(sout, 0, sizeof sout);
                            size_t osz6 = 16;
                            kern_return_t k6 = callMethod(conn, 6, NULL, 0, sin, sizeof sin, NULL, NULL, sout, &osz6);
                            uint32_t qid = 0; memcpy(&qid, sout, 4);
                            [o appendFormat:@" | sel6:kr=%d qid=%u osz=%zu", k6, qid, osz6];
                            if (k6 == 0 && qid) {
                                uint64_t in7[1] = { qid };
                                kern_return_t k7 = callMethod(conn, 7, in7, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                [o appendFormat:@" | sel7:kr=%d", k7];
                            }
                        }
                        closeSvc(conn);
                    }
                }
                [o appendString:@"\n"];
                release(svc); n++;
            }
            release(it);
        }
        return o;
    }
    if ([path isEqualToString:@"/racermet"]) {
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        int iters = atoi((q[@"iters"] ?: @"2000").UTF8String);
        int delayus = atoi((q[@"delayus"] ?: @"0").UTF8String);
        size_t mlen = (size_t)strtoul((q[@"len"] ?: @"0x8000").UTF8String, NULL, 0);
        if (!addr || iters <= 0) return @"usage: /racermet?addr=<va>&len=0x8000&iters=2000[&delayus=0]";
        if (!gMetalDev) return @"no Metal device (call /gpublit first)";
        gRaceAddr = addr; gRaceLen = mlen ? mlen : 0x8000;
        gRaceStop = 0; gRaceMaps = 0; gRaceWrites = 0; gRaceHits = 0;
        pthread_t tm, tw;
        pthread_create(&tm, NULL, RaceMetalThread, (void *)(intptr_t)iters);
        if (delayus > 0) usleep((useconds_t)delayus);
        pthread_create(&tw, NULL, RaceWriteThread, NULL);
        pthread_join(tm, NULL);
        pthread_join(tw, NULL);
        return [NSString stringWithFormat:@"racermet addr=0x%llx len=%zu maps=%llu writes=%llu hits=%llu",
                (unsigned long long)addr, gRaceLen, (unsigned long long)gRaceMaps,
                (unsigned long long)gRaceWrites, (unsigned long long)gRaceHits];
    }
    if ([path isEqualToString:@"/raceret"]) {
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        uint64_t gva = strtoull((q[@"gva"] ?: @"0x1510000000").UTF8String, NULL, 0);
        int iters = atoi((q[@"iters"] ?: @"2000").UTF8String);
        int delayus = atoi((q[@"delayus"] ?: @"0").UTF8String);
        int ci = q[@"ci"].length ? atoi(q[@"ci"].UTF8String) : 0;
        if (!addr || iters <= 0) return @"usage: /raceret?addr=<leafva>&gva=0x1510000000&iters=2000[&delayus=0][&ci=0]";
        if (ci < 0 || ci >= 8 || !gIOConns[ci]) return @"bad ci (need /ioopen first)";
        void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        gRaceCallFn = iok ? (int (*)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                                     uint64_t *, uint32_t *, void *, size_t *))dlsym(iok, "IOConnectCallMethod") : NULL;
        if (!gRaceCallFn) return @"IOConnectCallMethod missing";
        gRaceAddr = addr; gRaceGva = gva; gRaceConn = gIOConns[ci];
        gRaceStop = 0; gRaceMaps = 0; gRaceWrites = 0; gRaceHits = 0;
        pthread_t tm, tw;
        pthread_create(&tm, NULL, RaceMapThread, (void *)(intptr_t)iters);
        if (delayus > 0) usleep((useconds_t)delayus);
        pthread_create(&tw, NULL, RaceWriteThread, NULL);
        pthread_join(tm, NULL);
        pthread_join(tw, NULL);
        return [NSString stringWithFormat:@"raceret addr=0x%llx gva=0x%llx maps=%llu writes=%llu hits=%llu",
                (unsigned long long)addr, (unsigned long long)gva, (unsigned long long)gRaceMaps,
                (unsigned long long)gRaceWrites, (unsigned long long)gRaceHits];
    }
    if ([path isEqualToString:@"/iocall"]) {
        // 通用 IOConnectCallMethod（不重编就能试 selector）：klass, type, sel, scalars(hex,逗号), sin(hex), scout(n), sout(n)
        void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        if (!iok) return @"IOKit dlopen failed";
        CFMutableDictionaryRef (*matching)(const char *) = dlsym(iok, "IOServiceMatching");
        kern_return_t (*getServices)(mach_port_t, CFDictionaryRef, uint32_t *) = dlsym(iok, "IOServiceGetMatchingServices");
        uint32_t (*nextObj)(uint32_t) = dlsym(iok, "IOIteratorNext");
        kern_return_t (*openSvc)(uint32_t, mach_port_t, uint32_t, uint32_t *) = dlsym(iok, "IOServiceOpen");
        kern_return_t (*closeSvc)(uint32_t) = dlsym(iok, "IOServiceClose");
        void (*release)(uint32_t) = dlsym(iok, "IOObjectRelease");
        kern_return_t (*callMethod)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                                    uint64_t *, uint32_t *, void *, size_t *) = dlsym(iok, "IOConnectCallMethod");
        if (!matching || !getServices || !nextObj || !openSvc || !closeSvc || !release || !callMethod) return @"IOKit symbols missing";
        NSString *klass = q[@"klass"].length ? q[@"klass"] : @"IOGPU";
        uint32_t type = (uint32_t)strtoul((q[@"type"] ?: @"1").UTF8String, NULL, 0);
        uint32_t sel = (uint32_t)strtoul((q[@"sel"] ?: @"0").UTF8String, NULL, 0);
        int ci = q[@"ci"].length ? atoi(q[@"ci"].UTF8String) : -1;
        uint32_t conn = 0;
        if (ci >= 0 && ci < 8 && gIOConns[ci]) {
            conn = gIOConns[ci];
        } else {
            uint32_t it = 0;
            kern_return_t kr = getServices(0, matching(klass.UTF8String), &it);
            if (kr != 0 || !it) return [NSString stringWithFormat:@"getServices(%s) kr=%d", klass.UTF8String, kr];
            uint32_t svc = nextObj(it); release(it);
            if (!svc) return @"no service";
            kern_return_t orr = openSvc(svc, mach_task_self(), type, &conn); release(svc);
            if (orr != 0) return [NSString stringWithFormat:@"IOServiceOpen kr=%d", orr];
        }
        uint64_t scin[16]; uint32_t nsc = 0;
        NSString *scs = q[@"scalars"] ?: @"";
        if (scs.length) {
            for (NSString *t in [scs componentsSeparatedByString:@","]) {
                if (nsc >= 16) break;
                scin[nsc++] = strtoull(t.UTF8String, NULL, 0);
            }
        }
        uint8_t sinbuf[8192]; int sinlen = 0;
        NSString *sinhex = q[@"sin"] ?: @"";
        if (sinhex.length) sinlen = PSHexDecode(sinhex, sinbuf, (int)sizeof sinbuf);
        uint32_t scout = (uint32_t)strtoul((q[@"scout"] ?: @"0").UTF8String, NULL, 0);
        uint64_t scoutv[16]; memset(scoutv, 0, sizeof scoutv);
        if (scout > 16) scout = 16;
        uint32_t scoutcnt = scout;
        size_t soutsz = (size_t)strtoul((q[@"sout"] ?: @"0").UTF8String, NULL, 0);
        if (soutsz > (32u << 20)) soutsz = 32u << 20;   // 上限 32MB（sel8 要 ~17MB）
        uint8_t *soutbuf = soutsz ? calloc(1, soutsz) : NULL;
        if (soutsz && !soutbuf) return @"sout alloc failed";
        kern_return_t ck = callMethod(conn, sel, nsc ? scin : NULL, nsc, sinlen ? sinbuf : NULL, (size_t)sinlen,
                                      scout ? scoutv : NULL, scout ? &scoutcnt : NULL,
                                      soutsz ? soutbuf : NULL, soutsz ? &soutsz : NULL);
        NSMutableString *ro = [NSMutableString stringWithFormat:@"iocall %s type=%u sel=%u kr=%d", klass.UTF8String, type, sel, ck];
        for (uint32_t i = 0; i < scoutcnt && i < 16; i++) [ro appendFormat:@" | sc%u=0x%llx", i, (unsigned long long)scoutv[i]];
        if (soutsz) {
            [ro appendFormat:@" | sout(%zu)=", soutsz];
            for (size_t i = 0; i < soutsz && i < 64; i++) [ro appendFormat:@"%02x", soutbuf[i]];
        }
        if (soutbuf) free(soutbuf);
        if (ci < 0) closeSvc(conn);
        return ro;
    }
    if ([path isEqualToString:@"/ioopen"]) {
        // 持久连接：/ioopen?klass=IOGPU&type=1 → ci=N；然后 /iocall?...&ci=N；/ioclose?ci=N
        void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        if (!iok) return @"IOKit dlopen failed";
        CFMutableDictionaryRef (*matching)(const char *) = dlsym(iok, "IOServiceMatching");
        kern_return_t (*getServices)(mach_port_t, CFDictionaryRef, uint32_t *) = dlsym(iok, "IOServiceGetMatchingServices");
        uint32_t (*nextObj)(uint32_t) = dlsym(iok, "IOIteratorNext");
        kern_return_t (*openSvc)(uint32_t, mach_port_t, uint32_t, uint32_t *) = dlsym(iok, "IOServiceOpen");
        void (*release)(uint32_t) = dlsym(iok, "IOObjectRelease");
        if (!matching || !getServices || !nextObj || !openSvc || !release) return @"IOKit symbols missing";
        if (gIOConnCount >= 8) return @"too many open conns";
        NSString *klass = q[@"klass"].length ? q[@"klass"] : @"IOGPU";
        uint32_t type = (uint32_t)strtoul((q[@"type"] ?: @"1").UTF8String, NULL, 0);
        uint32_t it = 0;
        kern_return_t kr = getServices(0, matching(klass.UTF8String), &it);
        if (kr != 0 || !it) return [NSString stringWithFormat:@"getServices(%s) kr=%d", klass.UTF8String, kr];
        uint32_t svc = nextObj(it); release(it);
        if (!svc) return @"no service";
        uint32_t conn = 0;
        kern_return_t orr = openSvc(svc, mach_task_self(), type, &conn); release(svc);
        if (orr != 0) return [NSString stringWithFormat:@"IOServiceOpen kr=%d", orr];
        gIOConns[gIOConnCount] = conn;
        return [NSString stringWithFormat:@"ioopen ci=%d conn=0x%x (%s type=%u)", gIOConnCount++, conn, klass.UTF8String, type];
    }
    if ([path isEqualToString:@"/ioclose"]) {
        int ci = q[@"ci"].length ? atoi(q[@"ci"].UTF8String) : -1;
        if (ci < 0 || ci >= 8 || !gIOConns[ci]) return @"bad ci";
        void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        kern_return_t (*closeSvc)(uint32_t) = iok ? dlsym(iok, "IOServiceClose") : NULL;
        kern_return_t kr = closeSvc ? closeSvc(gIOConns[ci]) : -1;
        gIOConns[ci] = 0;
        return [NSString stringWithFormat:@"ioclose ci=%d kr=%d", ci, kr];
    }
    if ([path isEqualToString:@"/metal"]) {
        // 走官方 Metal 路径取 GPU device/queue/buffer（触发 IOGPU/AGX 正常映射路径）
        void *mf = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW);
        if (!mf) return @"Metal dlopen failed";
        id (*createDev)(void) = (id (*)(void))dlsym(mf, "MTLCreateSystemDefaultDevice");
        if (!createDev) return @"no MTLCreateSystemDefaultDevice";
        id dev = createDev();
        if (!dev) return @"metal: no device";
        id (*m0)(id, SEL) = (id (*)(id, SEL))(void *)objc_msgSend;
        id nm = m0(dev, NSSelectorFromString(@"name"));
        id q2 = m0(dev, NSSelectorFromString(@"newCommandQueue"));
        size_t mlen = q[@"len"].length ? (size_t)strtoul(q[@"len"].UTF8String, NULL, 0) : 0x4000;
        if (!mlen || mlen > (16 << 20)) mlen = 0x4000;
        id (*m2)(id, SEL, size_t, unsigned long) = (id (*)(id, SEL, size_t, unsigned long))(void *)objc_msgSend;
        id buf = m2(dev, NSSelectorFromString(@"newBufferWithLength:options:"), mlen, 0);
        return [NSString stringWithFormat:@"metal dev=%@ queue=%p buf=%p len=%zu",
                nm, (__bridge void *)q2, (__bridge void *)buf, mlen];
    }
    if ([path isEqualToString:@"/metal2"]) {
        // 观测 Metal GPU VA：MTLBuffer.gpuAddress + 反复 alloc/release 是否复用
        void *mf = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW);
        if (!mf) return @"Metal dlopen failed";
        id (*createDev)(void) = (id (*)(void))dlsym(mf, "MTLCreateSystemDefaultDevice");
        if (!createDev) return @"no MTLCreateSystemDefaultDevice";
        id dev = createDev();
        if (!dev) return @"metal2: no device";
        size_t mlen = q[@"len"].length ? (size_t)strtoul(q[@"len"].UTF8String, NULL, 0) : 0x4000;
        if (!mlen || mlen > (16 << 20)) mlen = 0x4000;
        int n = q[@"n"].length ? atoi(q[@"n"].UTF8String) : 4;
        if (n < 1) n = 1;
        if (n > 32) n = 32;
        SEL selNew = NSSelectorFromString(@"newBufferWithLength:options:");
        SEL selGpu = NSSelectorFromString(@"gpuAddress");
        SEL selCont = NSSelectorFromString(@"contents");
        SEL selResp = NSSelectorFromString(@"respondsToSelector:");
        void *(*msgNew)(void *, SEL, size_t, unsigned long) = (void *(*)(void *, SEL, size_t, unsigned long))(void *)objc_msgSend;
        BOOL (*msgResp)(void *, SEL, SEL) = (BOOL (*)(void *, SEL, SEL))(void *)objc_msgSend;
        uint64_t (*msgGpu)(void *, SEL) = (uint64_t (*)(void *, SEL))(void *)objc_msgSend;
        void *(*msgCont)(void *, SEL) = (void *(*)(void *, SEL))(void *)objc_msgSend;
        NSMutableString *ro = [NSMutableString stringWithFormat:@"metal2 len=%zu n=%d", mlen, n];
        for (int i = 0; i < n; i++) {
            void *buf = msgNew((__bridge void *)dev, selNew, mlen, 0);
            if (!buf) { [ro appendFormat:@" | [%d] nil", i]; continue; }
            uint64_t ga = 0;
            if (msgResp(buf, selResp, selGpu)) ga = msgGpu(buf, selGpu);
            void *cp = msgResp(buf, selResp, selCont) ? msgCont(buf, selCont) : NULL;
            [ro appendFormat:@" | [%d] gpu=0x%llx cpu=%p", i, (unsigned long long)ga, cp];
            CFRelease((CFTypeRef)buf);
        }
        return ro;
    }
    if ([path isEqualToString:@"/gpublit"]) {
        // 常驻 src/dst 两个 MTLBuffer；可选填字节；用 GPU blit 引擎拷 src→dst 后读回 dst
        void *mf = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW);
        if (!mf) return @"Metal dlopen failed";
        if (!gMetalDev) {
            id (*createDev)(void) = (id (*)(void))dlsym(mf, "MTLCreateSystemDefaultDevice");
            if (!createDev) return @"no MTLCreateSystemDefaultDevice";
            gMetalDev = createDev();
            if (!gMetalDev) return @"gpublit: no device";
            gMetalQueue = ((id (*)(id, SEL))(void *)objc_msgSend)(gMetalDev, NSSelectorFromString(@"newCommandQueue"));
        }
        if (q[@"drop"].length) {
            if (gMetalSrc) { ((void (*)(id, SEL))(void *)objc_msgSend)(gMetalSrc, NSSelectorFromString(@"release")); gMetalSrc = nil; }
            if (gMetalDst) { ((void (*)(id, SEL))(void *)objc_msgSend)(gMetalDst, NSSelectorFromString(@"release")); gMetalDst = nil; }
            gMetalLen = 0;
            if (q[@"bare"].length) return @"gpublit: bare drop done (src/dst released, no realloc)";
        }
        if (q[@"newq"].length) {
            if (gMetalQueue) { ((void (*)(id, SEL))(void *)objc_msgSend)(gMetalQueue, NSSelectorFromString(@"release")); gMetalQueue = nil; }
            gMetalQueue = ((id (*)(id, SEL))(void *)objc_msgSend)(gMetalDev, NSSelectorFromString(@"newCommandQueue"));
            if (!gMetalQueue) return @"gpublit: new queue failed";
        }
        size_t mlen = q[@"len"].length ? (size_t)strtoul(q[@"len"].UTF8String, NULL, 0) : 0x4000;
        if (!mlen || mlen > (16 << 20)) mlen = 0x4000;
        if (!gMetalSrc || gMetalLen != mlen) {
            SEL selNew = NSSelectorFromString(@"newBufferWithLength:options:");
            id (*msgNew)(id, SEL, size_t, unsigned long) = (id (*)(id, SEL, size_t, unsigned long))(void *)objc_msgSend;
            gMetalSrc = msgNew(gMetalDev, selNew, mlen, 0);
            gMetalDst = msgNew(gMetalDev, selNew, mlen, 0);
            gMetalLen = mlen;
            if (!gMetalSrc || !gMetalDst) { gMetalSrc = nil; gMetalDst = nil; gMetalLen = 0; return @"gpublit: buffer alloc failed"; }
        }
        uint64_t gpuSrc = ((uint64_t (*)(id, SEL))(void *)objc_msgSend)(gMetalSrc, NSSelectorFromString(@"gpuAddress"));
        uint64_t gpuDst = ((uint64_t (*)(id, SEL))(void *)objc_msgSend)(gMetalDst, NSSelectorFromString(@"gpuAddress"));
        void *cpuSrc = ((void *(*)(id, SEL))(void *)objc_msgSend)(gMetalSrc, NSSelectorFromString(@"contents"));
        void *cpuDst = ((void *(*)(id, SEL))(void *)objc_msgSend)(gMetalDst, NSSelectorFromString(@"contents"));
        if (q[@"fill"].length && cpuSrc) {
            unsigned v = 0; sscanf(q[@"fill"].UTF8String, "%x", &v);
            memset(cpuSrc, v & 0xff, mlen);
        }
        if (q[@"dfill"].length && cpuDst) {
            unsigned d = 0; sscanf(q[@"dfill"].UTF8String, "%x", &d);
            memset(cpuDst, d & 0xff, mlen);
        }
        id cb = ((id (*)(id, SEL))(void *)objc_msgSend)(gMetalQueue, NSSelectorFromString(@"commandBuffer"));
        id bl = ((id (*)(id, SEL))(void *)objc_msgSend)(cb, NSSelectorFromString(@"blitCommandEncoder"));
        ((void (*)(id, SEL, id, unsigned long, id, unsigned long, unsigned long))(void *)objc_msgSend)(
            bl, NSSelectorFromString(@"copyFromBuffer:sourceOffset:toBuffer:destinationOffset:size:"),
            gMetalSrc, 0, gMetalDst, 0, mlen);
        ((void (*)(id, SEL))(void *)objc_msgSend)(bl, NSSelectorFromString(@"endEncoding"));
        ((void (*)(id, SEL))(void *)objc_msgSend)(cb, NSSelectorFromString(@"commit"));
        ((void (*)(id, SEL))(void *)objc_msgSend)(cb, NSSelectorFromString(@"waitUntilCompleted"));
        long st = ((long (*)(id, SEL))(void *)objc_msgSend)(cb, NSSelectorFromString(@"status"));
        NSMutableString *ro = [NSMutableString stringWithFormat:@"gpublit len=%zu src={gpu=0x%llx cpu=%p} dst={gpu=0x%llx cpu=%p} status=%ld",
            mlen, (unsigned long long)gpuSrc, cpuSrc, (unsigned long long)gpuDst, cpuDst, st];
        if (cpuSrc) { const uint8_t *p = (const uint8_t *)cpuSrc; [ro appendString:@" src="]; for (int i = 0; i < 16; i++) [ro appendFormat:@"%02x", p[i]]; }
        if (cpuDst) { const uint8_t *p = (const uint8_t *)cpuDst; [ro appendString:@" dst="]; for (int i = 0; i < 16; i++) [ro appendFormat:@"%02x", p[i]]; }
        return ro;
    }
    if ([path isEqualToString:@"/upoke"]) {
        uint64_t a = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        NSString *hx = q[@"hex"] ?: @"";
        if (!a || !hx.length) return @"usage: /upoke?addr=0x...&hex=4142...";
        uint8_t buf[512]; int n = PSHexDecode(hx, buf, (int)sizeof buf);
        if (n <= 0) return @"upoke: bad hex";
        memcpy((void *)(uintptr_t)a, buf, (size_t)n);
        NSMutableString *ro = [NSMutableString stringWithFormat:@"upoke %#llx n=%d now=", (unsigned long long)a, n];
        for (int i = 0; i < n && i < 16; i++) [ro appendFormat:@"%02x", ((uint8_t *)(uintptr_t)a)[i]];
        return ro;
    }
    if ([path isEqualToString:@"/mmapstress"]) {
        // 页表分配压力：mmap 一段新 VA 并逐页 touch（触发 pmap 页表页分配/retype）；默认结束后 munmap，keep=1 保留
        size_t mb = q[@"mb"].length ? (size_t)strtoul(q[@"mb"].UTF8String, NULL, 0) : 32;
        if (!mb) mb = 32;
        if (mb > 1024) mb = 1024;
        size_t sz = mb << 20;
        uint8_t *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) return [NSString stringWithFormat:@"mmapstress: mmap failed errno=%d", errno];
        size_t touched = 0;
        for (size_t off = 0; off < sz; off += 16384) { p[off] = (uint8_t)((off >> 14) & 0xff); touched++; }
        if (!q[@"keep"].length) {
            munmap(p, sz);
            return [NSString stringWithFormat:@"mmapstress mb=%zu pages=%zu munmapped", mb, touched];
        }
        return [NSString stringWithFormat:@"mmapstress mb=%zu pages=%zu kept addr=%p", mb, touched, p];
    }
    if ([path isEqualToString:@"/diag"]) return ps_lara_diag();
    if ([path isEqualToString:@"/trace"]) return ps_lara_trace();
    if ([path isEqualToString:@"/help"]) return
        @"PerfScope HTTP control (0.0.0.0:8901, LAN-reachable)\n"
        @"  /ping\n  /status\n  /init\n  /snap\n  /probe\n"
        @"  /sysctl?name=hw.machine\n"
        @"  /kread?addr=0xfffffff...&len=64[&slide=1]      (single, <=16B aligned)\n  /mread?addr=&len=&slide=1   (chunked 16B windows, retry)\n  /mwrite?addr=&hex=&slide=1  (RMW window write + verify; needs /armwrite)\n  /save?tag=&addr=&len=  /restore?tag=  /snaps\n  /ps   /kfind?pat=hex&start=&len=  /features\n  /bulkreset  (explicit end+begin; only after a backward-refused message)\n  /quiesce?ms=3000  (drain ANE unload queue)\n  /bulkbegin  /bulkend  (16-byte bulk window fast reads, no ANE model load)\n  /xpaci?val=0x...   /xpacd?val=0x...\n"
        @"  /armwrite?ok=1    (启用 /kw，默认关)\n"
        @"  /kw?addr=0x...&val=0x...&size=1|2|4|8   (写内存并在回读)\n";
    if ([path isEqualToString:@"/info"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        KRWInfo i = krw_info();
        KRWProcessLayout l; memset(&l, 0, sizeof l);
        BOOL haveLayout = krw_process_layout(&l);
        NSMutableString *o = [NSMutableString stringWithFormat:
            @"pid=%d uid=%d euid=%d\nkernelBase=0x%llx kernelSlide=0x%llx capabilities=0x%llx\n",
            getpid(), getuid(), geteuid(),
            (unsigned long long)i.kernelBase, (unsigned long long)i.kernelSlide,
            (unsigned long long)i.capabilities];
        [o appendFormat:@"readableBase=0x%llx readableSize=0x%llx primitiveReadSize=%zu sourceGuardSize=%zu bulkReadWindowSize=%zu\nreversibleScratchBase=0x%llx reversibleScratchSize=%zu\n",
            (unsigned long long)i.readableBase, (unsigned long long)i.readableSize,
            i.primitiveReadSize, i.sourceGuardSize, i.bulkReadWindowSize,
            (unsigned long long)i.reversibleScratchBase, i.reversibleScratchSize];
        if (haveLayout)
            [o appendFormat:@"layout allproc=0x%llx allproc_slid=0x%llx procPid=0x%x procRO=0x%x procROCred=0x%x credLabel=0x%x labelSandbox=0x%x\n",
                (unsigned long long)l.allproc,
                (unsigned long long)(l.allproc + i.kernelSlide),
                l.procPidOffset, l.procROOffset, l.procROCredOffset,
                l.credLabelOffset, l.labelSandboxOffset];
        else
            [o appendString:@"layout unavailable\n"];
        return o;
    }
    if ([path isEqualToString:@"/reinit"]) {
        int ds = krw_deinit();
        self.krwReady = NO;
        self.tokensReady = NO;
        self.bulkReady = NO;
        BOOL ok = [self ensureKrw];
        return [NSString stringWithFormat:@"deinit=%d init=%s krwReady=%d last=%@",
                ds, ok ? "ok" : "fail", self.krwReady ? 1 : 0, krw_last_error() ?: @""];
    }
    if ([path isEqualToString:@"/lasterr"])
        return [NSString stringWithFormat:@"krw_is_ready=%d last=%@",
                krw_is_ready() ? 1 : 0, krw_last_error() ?: @""];
    if ([path isEqualToString:@"/xpaci"] || [path isEqualToString:@"/xpacd"]) {
        NSString *vs = q[@"val"]; if (!vs.length) return @"usage: /xpaci?val=0x...";
        uint64_t v = strtoull(vs.UTF8String, NULL, 0), a = v;
        if ([path isEqualToString:@"/xpaci"]) {
            register uint64_t x0 __asm__("x0") = a;
            __asm__ volatile(".long 0xdac143e0" : "+r"(x0));   // XPACI X0
            a = x0;
            return [NSString stringWithFormat:@"xpaci 0x%llx -> 0x%llx", v, a];
        } else {
            register uint64_t x0 __asm__("x0") = a;
            __asm__ volatile(".long 0xdac147e0" : "+r"(x0));   // XPACD X0
            a = x0;
            return [NSString stringWithFormat:@"xpacd 0x%llx -> 0x%llx", v, a];
        }
    }
    if ([path isEqualToString:@"/features"]) return
        @"implemented:\n"
        @"  status info lasterr reinit quiesce bulkbegin bulkend armwrite sysctl snap probe\n"
        @"  kread kw (<=16B aligned)  mread mwrite (chunked + RMW + verify)\n"
        @"  save restore snaps  ps  rusage freq spin  xpaci xpacd\n"
        @"  root root/drop whoami             — memory-only ucred uid/gid elevation\n"
        @"  shell?cmd=  shell/listen  shell/close — command exec / interactive sh :8902\n"
        @"planned (interfaces reserved, not implemented yet):\n"
        @"  /kcall?fn=&a0..a7  — needs callable kernel primitive (not data-only krw)\n"
        @"  /rc?proc=launchd   — RemoteCall session (TaskRop / thread_ro write, needs offsets)\n"
        @"  /sptm              — SPTM/PTE probe & retype experiment namespace\n";
    if ([path isEqualToString:@"/reg"]) {
        NSString *filter = q[@"filter"];
        if ([q[@"props"] isEqualToString:@"1"]) {
            NSUInteger mk = (NSUInteger)strtoul((q[@"maxkeys"] ?: @"60").UTF8String, NULL, 0);
            int mo = atoi((q[@"max"] ?: @"20").UTF8String);
            if (mo <= 0 || mo > 200) mo = 20;
            return [RegistryDetailFiltered(filter, mk ?: 60, mo) componentsJoinedByString:@"\n"];
        }
        int ml = atoi((q[@"max"] ?: @"80").UTF8String);
        return [RegistryProbeFiltered(filter, ml) componentsJoinedByString:@"\n"];
    }
    if ([path isEqualToString:@"/kread64"] || [path isEqualToString:@"/kwrite64"]) {
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        if (!addr) return @"usage: /kread64?addr=0x...[&slide=1] | /kwrite64?addr=&val=[&slide=1]";
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        if ([path isEqualToString:@"/kread64"]) {
            uint64_t v = 0;
            int rc = KRWReadRetry(addr, &v, 8);
            return rc == KRWStatusOK ? [NSString stringWithFormat:@"0x%llx = 0x%016llx", addr, v]
                                     : [NSString stringWithFormat:@"rc=%d last=%@", rc, krw_last_error() ?: @""];
        }
        if (!self.writeArmed) return @"write disabled: call /armwrite?ok=1 first";
        uint64_t val = strtoull((q[@"val"] ?: @"0").UTF8String, NULL, 0);
        uint64_t old = 0;
        int r0 = KRWReadRetry(addr, &old, 8);
        uint64_t nv = val;
        int rc = KRWWriteRetry(addr, &nv, 8);
        uint64_t back = 0; int r1 = KRWReadRetry(addr, &back, 8);
        return [NSString stringWithFormat:@"@0x%llx old=0x%016llx(rc=%d) write=%d readback=0x%016llx(rc=%d) %@",
                addr, old, r0, rc, back, r1, (rc == 0 && back == val) ? @"✓" : @"✗"];
    }
    if ([path isEqualToString:@"/status"])
        return [NSString stringWithFormat:@"krwReady=%d bulk=%d writeArmed=%d busy=%d hb=%lu "
                @"cursor=0x%llx windows=%lu restarts=%d age_ms=%llu",
                self.krwReady ? 1 : 0, self.bulkReady ? 1 : 0, self.writeArmed ? 1 : 0,
                self.busy ? 1 : 0, (unsigned long)self.hb,
                gBulkCursor, gBulkWindows, gBulkRestarts,
                gBulkStartedMs ? (KRWNowMs() - gBulkStartedMs) : 0ULL];
    if ([path isEqualToString:@"/init"]) {
        ps_trace_mark("/init enter");
        BOOL ok = [self ensureKrw];
        ps_trace_mark(ok ? "/init done ok" : "/init done fail");
        return ok ? @"krw ok" : @"krw fail";
    }
    if ([path isEqualToString:@"/snap"]) {
        NSMutableArray<NSString *> *L = [NSMutableArray array];
        SnapLines(L);
        return [L componentsJoinedByString:@"\n"];
    }
    if ([path isEqualToString:@"/probe"]) {
        NSMutableArray<NSString *> *L = [NSMutableArray array];
        ProbeLines(L);
        return [L componentsJoinedByString:@"\n"];
    }
    if ([path isEqualToString:@"/armwrite"]) {
        self.writeArmed = [q[@"ok"] isEqualToString:@"1"];
        return self.writeArmed ? @"write ARMED (/kw 可用)" : @"write disarmed";
    }
    if ([path isEqualToString:@"/kill"]) {
        pid_t kp = (pid_t)[q[@"pid"] intValue];
        int ksig = q[@"sig"].length ? [q[@"sig"] intValue] : 15;
        if (kp <= 0) return @"usage: /kill?pid=N[&sig=15]";
        errno = 0;
        int kret = kill(kp, ksig);
        int ke = errno;
        return [NSString stringWithFormat:@"kill(%d, %d) -> %d errno=%d (%s)", kp, ksig, kret, ke, strerror(ke)];
    }
    if ([path isEqualToString:@"/sysctl"]) {
        NSString *name = q[@"name"];
        if (!name.length) return @"usage: /sysctl?name=hw.machine";
        size_t len = 0;
        if (sysctlbyname(name.UTF8String, NULL, &len, NULL, 0) != 0)
            return [NSString stringWithFormat:@"sysctl %@: errno=%d %s", name, errno, strerror(errno)];
        if (len == 0) return [NSString stringWithFormat:@"sysctl %@: len=0", name];
        if (len > 8192) return [NSString stringWithFormat:@"sysctl %@: len=%zu (too big)", name, len];
        uint8_t *b = calloc(1, len);
        if (sysctlbyname(name.UTF8String, b, &len, NULL, 0) != 0) {
            int e = errno; free(b);
            return [NSString stringWithFormat:@"sysctl %@ read: errno=%d %s", name, e, strerror(e)];
        }
        NSMutableString *o = [NSMutableString stringWithFormat:@"sysctl %@ len=%zu\nhex=%s", name, len, ""];
        for (size_t i = 0; i < len; i++) [o appendFormat:@"%02x", b[i]];
        if (len == 4) { uint32_t v; memcpy(&v, b, 4); [o appendFormat:@"\nu32=%u", v]; }
        if (len == 8) { uint64_t v; memcpy(&v, b, 8); [o appendFormat:@"\nu64=%llu", v]; }
        BOOL printable = YES;
        for (size_t i = 0; i < len; i++) if (b[i] && (b[i] < 0x20 || b[i] > 0x7e)) { printable = NO; break; }
        if (printable) [o appendFormat:@"\nstr=%s", (char *)b];
        free(b);
        return o;
    }
    if ([path isEqualToString:@"/quiesce"]) {
        uint32_t ms = (uint32_t)strtoul((q[@"ms"] ?: @"3000").UTF8String, NULL, 0);
        int rc = krw_transport_quiesce(ms);
        return [NSString stringWithFormat:@"quiesce ms=%u rc=%d last=%@", ms, rc, krw_last_error() ?: @""];
    }
    if ([path isEqualToString:@"/bulkreset"]) {
        KRWBulkResetExplicit();
        return @"bulk reset done (end+begin). cursor cleared.";
    }
    if ([path isEqualToString:@"/bulkbegin"]) {
        int rc = krw_kread_bulk_session_begin();
        self.bulkReady = (rc == KRWStatusOK);
        return [NSString stringWithFormat:@"bulk_session_begin rc=%d last=%@", rc, krw_last_error() ?: @""];
    }
    if ([path isEqualToString:@"/bulkend"]) {
        int rc = krw_kread_bulk_session_end();
        self.bulkReady = NO;
        return [NSString stringWithFormat:@"bulk_session_end rc=%d last=%@", rc, krw_last_error() ?: @""];
    }
    if ([path isEqualToString:@"/spin"]) {
        unsigned long ms = strtoul((q[@"ms"] ?: @"1000").UTF8String, NULL, 0);
        int threads = atoi((q[@"threads"] ?: @"1").UTF8String);
        int qos = atoi((q[@"qos"] ?: @"0").UTF8String);
        return SpinReport(ms, threads, qos);
    }
    if ([path isEqualToString:@"/rusage"] || [path isEqualToString:@"/freq"]) {
        unsigned long ms = strtoul((q[@"ms"] ?: @"500").UTF8String, NULL, 0);
        return RUsageDelta(ms);
    }
    if ([path isEqualToString:@"/mread"]) {
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"64").UTF8String, NULL, 0);
        if (!addr) return @"usage: /mread?addr=0x...&len=64[&slide=1] (16B-window chunked)";
        if (len == 0 || len > (4 << 20)) len = 64;
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        size_t done = 0; NSString *err = nil;
        NSData *d = KRWChunkRead(addr, len, &done, &err);
        NSString *head = [NSString stringWithFormat:@"mread 0x%llx len=%lu done=%zu%@\n",
                          addr, len, done, err ? [NSString stringWithFormat:@" err=%@", err] : @""];
        return [head stringByAppendingString:HexDump(d, addr)];
    }
    if ([path isEqualToString:@"/mwrite"]) {
        if (!self.writeArmed) return @"write disabled: call /armwrite?ok=1 first";
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        NSString *hexs = q[@"hex"] ?: @"";
        if (!addr || hexs.length < 2) return @"usage: /mwrite?addr=0x...&hex=001122..[&slide=1]";
        NSMutableData *data = [NSMutableData data];
        const char *h = hexs.UTF8String;
        size_t hn = strlen(h);
        for (size_t i = 0; i + 1 < hn; i += 2) {
            char duo[3] = { h[i], h[i+1], 0 };
            unsigned v = 0;
            if (sscanf(duo, "%2x", &v) != 1) return @"bad hex";
            uint8_t b = (uint8_t)v;
            [data appendBytes:&b length:1];
        }
        if (data.length > (1 << 20)) return @"too big (>1MiB)";
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        size_t done = 0; NSString *det = nil;
        BOOL ok = KRWChunkWrite(addr, data, &done, &det);
        return [NSString stringWithFormat:@"mwrite 0x%llx len=%lu done=%zu %@%@",
                addr, (unsigned long)data.length, done, ok ? @"ok ✓" : @"FAIL",
                det ? [NSString stringWithFormat:@" (%@)", det] : @""];
    }
    if ([path isEqualToString:@"/save"]) {
        NSString *tag = q[@"tag"] ?: @"";
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"16").UTF8String, NULL, 0);
        if (!tag.length || !addr || !len || len > (1 << 20)) return @"usage: /save?tag=name&addr=0x...&len=64[&slide=1]";
        if (!SnapFilePath(tag)) return @"bad tag";
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        size_t done = 0; NSString *err = nil;
        NSData *d = KRWChunkRead(addr, len, &done, &err);
        if (err) return [NSString stringWithFormat:@"save 读失败: %@", err];
        SnapshotMap()[tag] = @{ @"addr": @(addr), @"data": d };
        NSString *fp = SnapFilePath(tag);
        NSMutableData *file = [NSMutableData dataWithBytes:&addr length:8];
        [file appendData:d];
        BOOL wok = [file writeToFile:fp atomically:YES];
        return [NSString stringWithFormat:@"saved tag=%@ addr=0x%llx len=%zu file=%@ ok=%d",
                tag, addr, done, fp.lastPathComponent, wok];
    }
    if ([path isEqualToString:@"/restore"]) {
        NSString *tag = q[@"tag"] ?: @"";
        NSDictionary *snap = SnapshotMap()[tag];
        if (!snap) {
            NSString *fp = SnapFilePath(tag);
            NSData *fd = fp ? [NSData dataWithContentsOfFile:fp] : nil;
            if (fd.length >= 8) {
                uint64_t a = 0; memcpy(&a, fd.bytes, 8);
                snap = @{ @"addr": @(a), @"data": [fd subdataWithRange:NSMakeRange(8, fd.length - 8)] };
                SnapshotMap()[tag] = snap;
            }
        }
        if (!snap) return [NSString stringWithFormat:@"no snapshot '%@'", tag];
        if (!self.writeArmed) return @"write disabled: call /armwrite?ok=1 first";
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        size_t done = 0; NSString *det = nil;
        BOOL ok = KRWChunkWrite([snap[@"addr"] unsignedLongLongValue], snap[@"data"], &done, &det);
        return [NSString stringWithFormat:@"restore tag=%@ addr=0x%llx len=%lu done=%zu %@%@",
                tag, [snap[@"addr"] unsignedLongLongValue], (unsigned long)[snap[@"data"] length], done,
                ok ? @"ok ✓" : @"FAIL", det ? [NSString stringWithFormat:@" (%@)", det] : @""];
    }
    if ([path isEqualToString:@"/snaps"]) {
        return [NSString stringWithFormat:@"in-memory tags: %@", [SnapshotMap().allKeys componentsJoinedByString:@", "]];
    }
    if ([path isEqualToString:@"/kfind"]) {
        NSString *phex = q[@"pat"] ?: @"";
        uint64_t start = strtoull((q[@"start"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"4096").UTF8String, NULL, 0);
        unsigned long maxhits = strtoul((q[@"max"] ?: @"8").UTF8String, NULL, 0);
        if (!phex.length || !start || !len || len > (64 << 20)) return @"usage: /kfind?pat=hex&start=0x...&len=4096[&max=8][&slide=1]";
        NSMutableData *pat = [NSMutableData data];
        for (size_t i = 0; i + 1 < phex.length; i += 2) {
            char duo[3] = { [phex characterAtIndex:i], [phex characterAtIndex:i+1], 0 };
            unsigned v = 0; if (sscanf(duo, "%2x", &v) != 1) return @"bad pat";
            uint8_t b = (uint8_t)v; [pat appendBytes:&b length:1];
        }
        if (pat.length == 0 || pat.length > 64) return @"pat 1..64 bytes";
        if (maxhits == 0 || maxhits > 256) maxhits = 8;
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) start += krw_info().kernelSlide;
        if (!PSKnownKcRange(start, len))
            return [NSString stringWithFormat:
                    @"refused: 0x%llx+%lu 不在已知映射的 kernelcache 区间 [0x%llx..0x%llx]+slide（/safemap）",
                    start, len, PS_KC_UNSLID_LO, PS_KC_UNSLID_HI];
        if (len > PS_KFIND_MAX_LEN)
            return [NSString stringWithFormat:@"refused: len=%lu > %llu；分块并沿返回的 next 续扫",
                    len, (unsigned long long)PS_KFIND_MAX_LEN];
        NSMutableString *o = [NSMutableString stringWithFormat:@"kfind pat=%@ start=0x%llx len=%lu\n", phex, start, len];
        unsigned long hits = 0;
        // Forward-only 16-byte window scan: bulk-window retargets must be
        // monotonic, otherwise the pointer goes through a transient zero
        // (host_statistics64 relay) and can panic another thread.
        uint64_t cur = start & ~0xFULL;
        uint64_t endAddr = start + len;
        size_t skip = (size_t)(start - cur);
        NSMutableData *tail = [NSMutableData data];   // carry last pat.len-1 bytes
        NSString *readErr = nil;
        unsigned long windows = 0;
        while (cur < endAddr) {
            uint8_t win[16];
            int rc = KRWReadRetry(cur, win, 16);
            if (rc != KRWStatusOK) {
                readErr = [NSString stringWithFormat:@"@0x%llx rc=%d %@", cur, rc, krw_last_error() ?: @""];
                break;
            }
            windows++;
            if ((windows & 0x7FF) == 0) usleep(500);   // 节流：每 2048 窗 0.5 ms
            NSMutableData *join = [NSMutableData dataWithData:tail];
            uint64_t base = cur - tail.length;
            [join appendBytes:win length:16];
            const uint8_t *jb = join.bytes;
            for (size_t i = 0; i + pat.length <= join.length && hits < maxhits; i++) {
                if (memcmp(jb + i, pat.bytes, pat.length) == 0) {
                    uint64_t hb = base + i;
                    if (hb >= start && hb + pat.length <= endAddr) {
                        [o appendFormat:@"  hit 0x%llx\n", hb];
                        hits++;
                    }
                }
            }
            NSUInteger keep = pat.length > 1 ? pat.length - 1 : 0;
            if (join.length > keep)
                tail = [[join subdataWithRange:NSMakeRange(join.length - keep, keep)] mutableCopy];
            else tail = join;
            (void)skip;
            cur += 16;
        }
        if (windows) [o appendFormat:@"windows=%lu ", windows];
        if (readErr) [o appendFormat:@"read_err=%@ ", readErr];
        [o appendFormat:@"hits=%lu next=0x%llx", hits, (cur < endAddr) ? cur : 0ULL];
        return o;
    }
    if ([path isEqualToString:@"/ps"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        KRWProcessLayout l; memset(&l, 0, sizeof l);
        if (!krw_process_layout(&l)) return @"no process layout";
        uint64_t slide = krw_info().kernelSlide;
        uint64_t headAddr = l.allproc + slide;
        uint8_t headw[16]; memset(headw, 0, sizeof headw);
        int hrc = KRWSafeWindow(headAddr & ~0xFULL, headw);
        if (hrc != KRWStatusOK) return [NSString stringWithFormat:@"allproc read failed rc=%d %@", hrc, krw_last_error() ?: @""];
        uint64_t p = 0; memcpy(&p, headw + (headAddr & 0xF), 8);
        int want = q[@"pid"] ? atoi(q[@"pid"].UTF8String) : -1;
        int lim = q[@"limit"] ? atoi(q[@"limit"].UTF8String) : 300;
        if (lim <= 0 || lim > 2000) lim = 300;
        NSMutableString *o = [NSMutableString stringWithString:@"pid\tproc\tcomm\tname\n"];
        int n = 0, seen = 0;
        while (p && n < lim && seen < 4000) {
            seen++;
            // ONE ascending 0x600-byte chunk per proc: pid@0x60, comm@0x55c,
            // name@0x56d, le_next@0x00 — no backward jump inside a proc.
            size_t done = 0; NSString *err = nil;
            NSData *chunk = KRWChunkRead(p, 0x600, &done, &err);
            if (err || done < 0x5b0) {
                [o appendFormat:@"read err at 0x%llx: %@ (done=%zu) %@", p, err ?: @"short", done, gBulkBlockMsg ?: @""];
                break;
            }
            const uint8_t *c = chunk.bytes;
            int32_t pid = 0; memcpy(&pid, c + 0x60, 4);
            NSString *comm = @"?";
            const uint8_t *cb = c + 0x55c; size_t cl = strnlen((const char *)cb, 16);
            if (cl) comm = [[NSString alloc] initWithBytes:cb length:cl encoding:NSUTF8StringEncoding] ?: @"?";
            NSString *name = comm;
            const uint8_t *nb = c + 0x56d; size_t nl = strnlen((const char *)nb, 32);
            if (nl) name = [[NSString alloc] initWithBytes:nb length:nl encoding:NSUTF8StringEncoding] ?: comm;
            if (want < 0 || pid == want) {
                [o appendFormat:@"%d\t0x%llx\t%@\t%@\n", pid, p, comm, name];
                n++;
                if (want >= 0) break;
            }
            uint64_t nxt = 0; memcpy(&nxt, c, 8);
            if (nxt == p || nxt == headAddr) break;
            p = nxt;
        }
        [o appendFormat:@"total=%d scanned=%d bulk_restarts=%d", n, seen, gBulkRestarts];
        return o;
    }
    if ([path isEqualToString:@"/kfind"]) {
        NSString *phex = q[@"pat"] ?: @"";
        uint64_t start = strtoull((q[@"start"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"4096").UTF8String, NULL, 0);
        unsigned long maxhits = strtoul((q[@"max"] ?: @"8").UTF8String, NULL, 0);
        if (!phex.length || !start || !len || len > (64 << 20)) return @"usage: /kfind?pat=hex&start=0x...&len=4096[&max=8][&slide=1]";
        NSMutableData *pat = [NSMutableData data];
        for (size_t i = 0; i + 1 < phex.length; i += 2) {
            char duo[3] = { [phex characterAtIndex:i], [phex characterAtIndex:i+1], 0 };
            unsigned v = 0; if (sscanf(duo, "%2x", &v) != 1) return @"bad pat";
            uint8_t b = (uint8_t)v; [pat appendBytes:&b length:1];
        }
        if (pat.length == 0 || pat.length > 64) return @"pat 1..64 bytes";
        if (maxhits == 0 || maxhits > 256) maxhits = 8;
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) start += krw_info().kernelSlide;
        if (!PSKnownKcRange(start, len))
            return [NSString stringWithFormat:
                    @"refused: 0x%llx+%lu 不在已知映射的 kernelcache 区间 [0x%llx..0x%llx]+slide（/safemap）",
                    start, len, PS_KC_UNSLID_LO, PS_KC_UNSLID_HI];
        if (len > PS_KFIND_MAX_LEN)
            return [NSString stringWithFormat:@"refused: len=%lu > %llu；分块并沿返回的 next 续扫",
                    len, (unsigned long long)PS_KFIND_MAX_LEN];
        NSMutableString *o = [NSMutableString stringWithFormat:@"kfind pat=%@ start=0x%llx len=%lu\n", phex, start, len];
        unsigned long hits = 0;
        // Forward-only 16-byte window scan: bulk-window retargets must be
        // monotonic, otherwise the pointer goes through a transient zero
        // (host_statistics64 relay) and can panic another thread.
        uint64_t cur = start & ~0xFULL;
        uint64_t endAddr = start + len;
        size_t skip = (size_t)(start - cur);
        NSMutableData *tail = [NSMutableData data];   // carry last pat.len-1 bytes
        NSString *readErr = nil;
        unsigned long windows = 0;
        while (cur < endAddr) {
            uint8_t win[16];
            int rc = KRWReadRetry(cur, win, 16);
            if (rc != KRWStatusOK) {
                readErr = [NSString stringWithFormat:@"@0x%llx rc=%d %@", cur, rc, krw_last_error() ?: @""];
                break;
            }
            windows++;
            if ((windows & 0x7FF) == 0) usleep(500);   // 节流：每 2048 窗 0.5 ms
            NSMutableData *join = [NSMutableData dataWithData:tail];
            uint64_t base = cur - tail.length;
            [join appendBytes:win length:16];
            const uint8_t *jb = join.bytes;
            for (size_t i = 0; i + pat.length <= join.length && hits < maxhits; i++) {
                if (memcmp(jb + i, pat.bytes, pat.length) == 0) {
                    uint64_t hb = base + i;
                    if (hb >= start && hb + pat.length <= endAddr) {
                        [o appendFormat:@"  hit 0x%llx\n", hb];
                        hits++;
                    }
                }
            }
            NSUInteger keep = pat.length > 1 ? pat.length - 1 : 0;
            if (join.length > keep)
                tail = [[join subdataWithRange:NSMakeRange(join.length - keep, keep)] mutableCopy];
            else tail = join;
            (void)skip;
            cur += 16;
        }
        if (windows) [o appendFormat:@"windows=%lu ", windows];
        if (readErr) [o appendFormat:@"read_err=%@ ", readErr];
        [o appendFormat:@"hits=%lu next=0x%llx", hits, (cur < endAddr) ? cur : 0ULL];
        return o;
    }
    if ([path isEqualToString:@"/ps"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        KRWProcessLayout l; memset(&l, 0, sizeof l);
        if (!krw_process_layout(&l)) return @"no process layout";
        uint64_t slide = krw_info().kernelSlide;
        uint64_t headAddr = l.allproc + slide;
        uint64_t p = 0;
        if (KRWReadRetry(headAddr, &p, 8) != KRWStatusOK) return @"allproc read failed";
        int want = q[@"pid"] ? atoi(q[@"pid"].UTF8String) : -1;
        int lim = q[@"limit"] ? atoi(q[@"limit"].UTF8String) : 300;
        if (lim <= 0 || lim > 2000) lim = 300;
        NSMutableString *o = [NSMutableString stringWithString:@"pid\tproc\tcomm\tname\n"];
        int n = 0, seen = 0;
        while (p && n < lim && seen < 4000) {
            seen++;
            int32_t pid = 0;
            if (KRWReadRetry(p + l.procPidOffset, &pid, 4) != KRWStatusOK) break;
            if (want >= 0 && pid != want) {
                uint64_t nxt0 = 0;
                if (KRWReadRetry(p, &nxt0, 8) != KRWStatusOK || nxt0 == p || nxt0 == headAddr) break;
                p = nxt0; continue;
            }
            size_t done = 0; NSString *err = nil;
            NSData *dc = KRWChunkRead(p + 0x55c, 16, &done, &err);
            NSString *comm = @"?";
            if (dc.length) {
                NSData *z = [dc subdataWithRange:NSMakeRange(0, MIN(dc.length, (NSUInteger)16))];
                const uint8_t *b = z.bytes; NSUInteger k = 0;
                while (k < z.length && b[k]) k++;
                if (k) comm = [[NSString alloc] initWithBytes:b length:k encoding:NSUTF8StringEncoding] ?: @"?";
            }
            NSData *dn = KRWChunkRead(p + 0x56d, 32, &done, &err);
            NSString *name = comm;
            if (dn.length) {
                const uint8_t *b = dn.bytes; NSUInteger k = 0;
                while (k < dn.length && b[k]) k++;
                if (k) name = [[NSString alloc] initWithBytes:b length:k encoding:NSUTF8StringEncoding] ?: comm;
            }
            [o appendFormat:@"%d\t0x%llx\t%@\t%@\n", pid, p, comm, name];
            n++;
            uint64_t nxt = 0;
            if (KRWReadRetry(p, &nxt, 8) != KRWStatusOK) break;
            if (nxt == p || nxt == headAddr) break;
            p = nxt;
        }
        [o appendFormat:@"total=%d scanned=%d", n, seen];
        return o;
    }
    // ---- memory-only root shell -------------------------------------------
    // /root            walk allproc -> proc_ro -> ucred and zero this
    //                  process's uid/gid cluster in place (no file writes)
    // /root/drop       restore the saved original uid/gid values
    // /whoami          uid/euid/gid + located kernel pointers
    // /shell?cmd=...   run one command, stdout+stderr returned
    // /shell/listen    interactive /bin/sh on 127.0.0.1:8902
    // /shell/close     stop the listener
    if ([path isEqualToString:@"/root"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        NSString *detail = nil;
        NSString *res = rs_root_elevate(&detail);
        return [NSString stringWithFormat:@"%@\n%@", res, detail ?: @""];
    }
    if ([path isEqualToString:@"/root/drop"]) return rs_root_drop();
    if ([path isEqualToString:@"/whoami"]) return rs_status();
    if ([path isEqualToString:@"/shell"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        NSString *cmd = q[@"cmd"];
        if (!cmd.length) return @"usage: /shell?cmd=id";
        int st = -1;
        NSString *out = rs_run_command(cmd, &st, 30.0);
        return [NSString stringWithFormat:@"$ %@\n%@\n[exit=%d uid=%d]",
                cmd, out ?: @"", st, getuid()];
    }
    if ([path isEqualToString:@"/shell/listen"]) {
        uint16_t port = (uint16_t)strtoul((q[@"port"] ?: @"8902").UTF8String, NULL, 0);
        if (!port) port = 8902;
        NSString *err = nil;
        if (!rs_shell_listen(port, &err))
            return [NSString stringWithFormat:@"shell listen failed: %@", err ?: @"?"];
        return [NSString stringWithFormat:
                @"root shell listening on 127.0.0.1:%u (nc 127.0.0.1 %u from iSH)", port, port];
    }
    if ([path isEqualToString:@"/shell/close"]) {
        rs_shell_close();
        return @"root shell listener closed";
    }
    if ([path isEqualToString:@"/rc"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        NSString *proc = q[@"proc"] ?: @"SpringBoard";
        char err[256] = {0};
        int cr = ps_lara_rc_init(proc.UTF8String, err, sizeof err);
        if (cr != 0) return [NSString stringWithFormat:@"RemoteCall init failed: %s", err];
        return [NSString stringWithFormat:@"RemoteCall init OK on %@ (rc_ready=%d)", proc, ps_lara_rc_ready()];
    }
    if ([path isEqualToString:@"/rcui"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if (!ps_lara_rc_ready()) {
            char e0[256] = {0};
            if (ps_lara_rc_init("SpringBoard", e0, sizeof e0) != 0)
                return [NSString stringWithFormat:@"rc init failed: %s", e0];
        }
        NSString *op = q[@"op"] ?: @"show";
        if ([op isEqualToString:@"hide"]) {
            int r = ps_lara_rcui_hide();
            return [NSString stringWithFormat:@"rcui hide rc=%d", r];
        }
        if ([op isEqualToString:@"remove"]) {
            int r = ps_lara_rcui_remove();
            return [NSString stringWithFormat:@"rcui remove rc=%d", r];
        }
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *dir = @"/private/var/tmp/rcov";
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];
        NSMutableArray *paths = [NSMutableArray array];
        for (int i = 0; i < 25; i++) {
            NSString *src = [[NSBundle mainBundle] pathForResource:[NSString stringWithFormat:@"rcov_frame_%02d", i] ofType:@"png"];
            if (!src) continue;
            NSString *dst = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"frame_%02d.png", i]];
            [fm removeItemAtPath:dst error:NULL];
            if ([fm copyItemAtPath:src toPath:dst error:NULL]) [paths addObject:dst];
        }
        if (paths.count == 0) return @"rcui: no frame resources found in bundle";
        double x = q[@"x"] ? q[@"x"].doubleValue : 240.0;
        double y = q[@"y"] ? q[@"y"].doubleValue : 540.0;
        double w = q[@"w"] ? q[@"w"].doubleValue : 150.0;
        double h = q[@"h"] ? q[@"h"].doubleValue : 212.0;
        char err[256] = {0};
        int r = ps_lara_rcui_show(paths, x, y, w, h, err, sizeof err);
        return [NSString stringWithFormat:@"rcui show rc=%d frames=%lu (%.0f,%.0f %.0fx%.0f) %s",
                r, (unsigned long)paths.count, x, y, w, h, err];
    }
    if ([path isEqualToString:@"/rccall"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if (!ps_lara_rc_ready()) {
            char e0[256] = {0};
            if (ps_lara_rc_init("SpringBoard", e0, sizeof e0) != 0)
                return [NSString stringWithFormat:@"rc init failed: %s", e0];
        }
        NSString *fn = q[@"fn"] ?: @"getpid";
        NSString *argsStr = q[@"args"] ?: @"";
        uint64_t args[8] = {0}; int n = 0;
        if (argsStr.length) {
            for (NSString *t in [argsStr componentsSeparatedByString:@","]) {
                if (n >= 8) break;
                NSString *tt = [t stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                if (!tt.length) continue;
                args[n++] = strtoull(tt.UTF8String, NULL, 0);
            }
        }
        uint64_t ret = 0; char e[256] = {0};
        int rc = ps_lara_rc_call(fn.UTF8String, args, n, &ret, e, sizeof e);
        if (rc != 0) return [NSString stringWithFormat:@"rccall %@ failed: %s", fn, e];
        return [NSString stringWithFormat:@"rccall %@ -> 0x%llx (%llu)", fn, ret, ret];
    }
    if ([path isEqualToString:@"/rcsystem"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if (!ps_lara_rc_ready()) {
            char e0[256] = {0};
            if (ps_lara_rc_init("SpringBoard", e0, sizeof e0) != 0)
                return [NSString stringWithFormat:@"rc init failed: %s", e0];
        }
        NSString *cmd = q[@"cmd"];
        if (!cmd.length) return @"usage: /rcsystem?cmd=<cmd>  (system() inside SpringBoard)";
        uint64_t ret = 0; char e[256] = {0};
        int rc = ps_lara_rc_system(cmd.UTF8String, &ret, e, sizeof e);
        if (rc != 0) return [NSString stringWithFormat:@"rcsystem failed: %s", e];
        return [NSString stringWithFormat:@"rcsystem ret=%llu (system() in SpringBoard)", ret];
    }
    if ([path isEqualToString:@"/file"]) {
        NSString *fp = q[@"path"];
        if (!fp.length) return @"usage: /file?path=/private/var/... [&off=0&len=4096]";
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:fp];
        if (!fh) return [NSString stringWithFormat:@"open failed: %s", strerror(errno)];
        unsigned long long off = strtoull((q[@"off"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"4096").UTF8String, NULL, 0);
        if (len > (1 << 20)) len = 1 << 20;
        @try { [fh seekToFileOffset:off]; } @catch (NSException *ex) {}
        NSData *d = nil;
        @try { d = [fh readDataOfLength:len]; } @catch (NSException *ex) { d = nil; }
        [fh closeFile];
        if (!d) return @"read failed";
        NSMutableString *o = [NSMutableString stringWithFormat:@"file %@ off=%llu len=%lu\n", fp, off, (unsigned long)d.length];
        if ([q[@"text"] isEqualToString:@"1"]) [o appendString:[[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @""];
        else [o appendString:HexDump(d, off)];
        return o;
    }
    if ([path isEqualToString:@"/kcall"] || [path isEqualToString:@"/sptm"])
        return @"reserved: not implemented in data-only krw build (see /features)";
    if ([path isEqualToString:@"/respring"]) {
        return TryRespring();
    }
    if ([path isEqualToString:@"/font"]) {
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        NSString *op = q[@"op"] ?: @"status";
        return PFFontOp2(op, q);
    }
    if ([path isEqualToString:@"/kread"]) {
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        unsigned long len = strtoul((q[@"len"] ?: @"64").UTF8String, NULL, 0);
        if (!addr) return @"usage: /kread?addr=0x...&len=64[&slide=1] (chunked 16B windows)";
        if (len == 0 || len > (4 << 20)) len = 64;
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        size_t done = 0; NSString *err = nil;
        NSData *d = KRWChunkRead(addr, len, &done, &err);
        NSString *head = [NSString stringWithFormat:@"kread 0x%llx len=%lu done=%zu%@\n",
                          addr, len, done, err ? [NSString stringWithFormat:@" err=%@", err] : @""];
        return [head stringByAppendingString:HexDump(d, addr)];
    }
    if ([path isEqualToString:@"/kw"]) {
        if (!self.writeArmed) return @"write disabled: call /armwrite?ok=1 first";
        uint64_t addr = strtoull((q[@"addr"] ?: @"0").UTF8String, NULL, 0);
        uint64_t val  = strtoull((q[@"val"] ?: @"0").UTF8String, NULL, 0);
        unsigned long size = strtoul((q[@"size"] ?: @"8").UTF8String, NULL, 0);
        if (!addr) return @"usage: /kw?addr=0x...&val=0x...&size=8";
        if (size != 1 && size != 2 && size != 4 && size != 8) return @"size must be 1/2/4/8";
        if (!self.krwReady && ![self ensureKrw]) return @"krw not ready";
        if ([q[@"slide"] isEqualToString:@"1"]) addr += krw_info().kernelSlide;
        uint8_t oldv[8] = {0}, newv[8] = {0};
        int r0 = krw_kreadbuf(addr, oldv, size);
        memcpy(newv, &val, size);
        int rc = krw_kwritebuf(addr, newv, size);
        uint8_t back[8] = {0};
        int r1 = krw_kreadbuf(addr, back, size);
        return [NSString stringWithFormat:@"kw addr=0x%llx size=%lu val=0x%llx read_rc=%d old=%016llx write_rc=%d readback=%016llx",
                addr, size, val, r0, *(uint64_t *)oldv, rc, *(uint64_t *)back];
    }
    return @"unknown endpoint; see /help";
}


#pragma mark - lifecycle (socket-carrier teardown)

- (void)lifecycleTeardown:(NSString *)why
{
    if (!self.krwReady && !ps_lara_ready()) return;
    if (!self.httpQueue) return;
    dispatch_async(self.httpQueue, ^{
        if (!self.krwReady && !ps_lara_ready()) return;
        [self log:[NSString stringWithFormat:@"lifecycle(%@): ds_fini → 恢复 socket carrier", why]];
        ps_lara_shutdown();
        self.krwReady = NO;
        self.bulkReady = NO;
    });
}

- (void)appWillResignActive { [self lifecycleTeardown:@"willResignActive"]; }
- (void)appDidEnterBackground { [self lifecycleTeardown:@"didEnterBackground"]; }
- (void)appWillTerminate { [self lifecycleTeardown:@"willTerminate"]; }

@end

@interface PerfScopeSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation PerfScopeSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    (void)session; (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [PerfScopeViewController new];
    [self.window makeKeyAndVisible];
}
@end

@interface PerfScopeAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation PerfScopeAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}
@end

int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(PerfScopeAppDelegate.class));
    }
}
