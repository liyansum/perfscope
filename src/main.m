// PerfScope — performance observability app
// Target: iPhone15,2 (A16, T8120) / iOS 27.0.1 (24A446)
// Phase 1 (read-only):
//   - Terminus (ANE) kernel r/w session + sandbox token
//   - HID vendor sensors: SoC / PMU / charger temperatures, rails (V/I)
//   - Battery & adapter via IOPS / IOKit
//   - thermalState / low power mode / thermal pressure notify
//   - IOReport permission probe (CPU/GPU residency & energy)
//   - IORegistry probe for CLPC / PMGR / PMP nodes

#import "krw.h"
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

extern int64_t sandbox_extension_consume(const char *token);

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

#pragma mark - IOReport probe

static NSArray<NSString *> *IOReportProbe(void)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    void *h = dlopen("/usr/lib/libIOReport.dylib", RTLD_NOW);
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/IOReport.framework/IOReport", RTLD_NOW);
    if (!h) {
        [out addObject:@"IOReport: dlopen 失败 (libIOReport.dylib 不存在?)"];
        return out;
    }
    typedef CFMutableDictionaryRef (*CopyAllFn)(uint64_t, uint64_t);
    typedef CFMutableDictionaryRef (*CopyGroupFn)(CFStringRef, CFStringRef, uint64_t, uint64_t, uint64_t);
    CopyAllFn copyAll = (CopyAllFn)dlsym(h, "IOReportCopyAllChannels");
    CopyGroupFn copyGroup = (CopyGroupFn)dlsym(h, "IOReportCopyChannelsInGroup");
    [out addObject:[NSString stringWithFormat:@"IOReport: dlopen ok, symbols copyAll=%s copyGroup=%s",
                    copyAll ? "y" : "n", copyGroup ? "y" : "n"]];
    if (copyAll) {
        CFMutableDictionaryRef chs = copyAll(0, 0);
        if (!chs) {
            [out addObject:@"IOReportCopyAllChannels → NULL（大概率 sandbox 拒绝: kIOReturnNotPrivileged）"];
        } else {
            NSDictionary *d = CFBridgingRelease(chs);
            [out addObject:[NSString stringWithFormat:@"IOReportCopyAllChannels ok: %lu keys: %@",
                            (unsigned long)d.count, DictBrief(d, 8)]];
        }
    }
    if (copyGroup) {
        for (NSString *group in @[@"CPU Stats", @"GPU Stats", @"Energy Model", @"PMP", @"SoC Stats"]) {
            CFMutableDictionaryRef ch = copyGroup((__bridge CFStringRef)group, NULL, 0, 0, 0);
            if (!ch) { [out addObject:[NSString stringWithFormat:@"group %@ → NULL", group]]; continue; }
            NSDictionary *d = CFBridgingRelease(ch);
            [out addObject:[NSString stringWithFormat:@"group %@ → %lu keys", group, (unsigned long)d.count]];
        }
    }
    return out;
}

#pragma mark - IORegistry CLPC/PMGR/PMP probe

static NSArray<NSString *> *RegistryProbe(void)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!h) return @[@"IOKit dlopen 失败"];
    typedef CFMutableDictionaryRef (*MatchingFn)(const char *);
    typedef unsigned int (*GetServiceFn)(unsigned int, CFDictionaryRef);
    typedef int (*CreatePropsFn)(unsigned int, CFMutableDictionaryRef *, CFAllocatorRef, unsigned int);
    typedef int (*ReleaseFn)(unsigned int);
    MatchingFn matching = (MatchingFn)dlsym(h, "IOServiceMatching");
    GetServiceFn get = (GetServiceFn)dlsym(h, "IOServiceGetMatchingService");
    CreatePropsFn props = (CreatePropsFn)dlsym(h, "IORegistryEntryCreateCFProperties");
    ReleaseFn rel = (ReleaseFn)dlsym(h, "IOObjectRelease");
    if (!matching || !get || !props || !rel) return @[@"IOKit registry 符号缺失"];
    for (NSString *cls in @[@"AppleT8120CLPC", @"AppleT8120PMGR", @"ApplePMGR", @"ApplePMP", @"ApplePMPThermal"]) {
        CFDictionaryRef m = matching(cls.UTF8String);
        unsigned int svc = m ? get(0, m) : 0;
        if (!svc) { [out addObject:[NSString stringWithFormat:@"%@: 无此服务", cls]]; continue; }
        CFMutableDictionaryRef pd = NULL;
        int r = props(svc, &pd, kCFAllocatorDefault, 0);
        if (r != 0 || !pd) {
            [out addObject:[NSString stringWithFormat:@"%@: svc=%#x createProps rc=%#x", cls, svc, r]];
        } else {
            NSDictionary *d = CFBridgingRelease(pd);
            [out addObject:[NSString stringWithFormat:@"%@: svc=%#x props=%lu { %@ }",
                            cls, svc, (unsigned long)d.count, DictBrief(d, 10)]];
        }
        rel(svc);
    }
    return out;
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
@property(nonatomic) NSMutableArray<NSString *> *pending;
@property(nonatomic) BOOL flushScheduled;
@end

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
    self.pending = [NSMutableArray array];

    self.krwInitButton = [self mkButton:@"① 初始化内核 (Terminus krw)" sel:@selector(tapInit)];
    self.snapButton = [self mkButton:@"② 读取性能快照（温度/电压/电流/电池/限频）" sel:@selector(tapSnap)];
    self.probeButton = [self mkButton:@"③ IOReport / CLPC·PMGR 探测" sel:@selector(tapProbe)];

    for (UIView *v in @[self.output, self.krwInitButton, self.snapButton, self.probeButton]) [self.view addSubview:v];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:10],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-10],
        [self.output.bottomAnchor constraintEqualToAnchor:self.krwInitButton.topAnchor],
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
}

#pragma mark logging

- (void)flush
{
    if (!self.pending.count) return;
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", [self.pending componentsJoinedByString:@"\n"]];
    [self.pending removeAllObjects];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
}

- (void)log:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pending addObject:line];
        if (self.flushScheduled) return;
        self.flushScheduled = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            self.flushScheduled = NO;
            [self flush];
        });
    });
}

- (void)setBusy:(BOOL)b
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.busy = b;
        self.krwInitButton.enabled = !b;
        self.snapButton.enabled = !b;
        self.probeButton.enabled = !b;
    });
}

- (void)runBlock:(void (^)(void))body
{
    if (self.busy) return;
    [self setBusy:YES];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        body();
        [self setBusy:NO];
    });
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
        [self log:@"\n==== 性能快照 ===="];
        [self log:[NSString stringWithFormat:@"%@", ReadLimitsBlock()]];

        [self log:@"\n-- 温度传感器 (HID 0xff00 usage5) --"];
        NSString *err = nil;
        NSArray<NSString *> *temps = HIDReadPage(@{@"PrimaryUsagePage": @0xff00, @"PrimaryUsage": @5}, 0xff00, 5, 15, &err);
        if (!temps) [self log:[NSString stringWithFormat:@"HID 温度读取失败: %@", err ?: @"?"]];
        else if (!temps.count) [self log:@"（无传感器/全为 NaN）"];
        else for (NSString *l in temps) [self log:l];

        [self log:@"\n-- 电源轨/充电 (HID 0xff08, usage2=A usage3=V) --"];
        err = nil;
        NSArray<NSString *> *rails = HIDReadPage(@{@"PrimaryUsagePage": @0xff08}, 0xff08, 0, 25, &err);
        if (!rails) [self log:[NSString stringWithFormat:@"HID 电源轨读取失败: %@", err ?: @"?"]];
        else if (!rails.count) [self log:@"（无电源轨传感器）"];
        else for (NSString *l in rails) [self log:l];

        [self log:@"\n-- 电池 / 适配器 (IOPS) --"];
        for (NSString *l in ReadPowerSources()) [self log:l];

        UIDevice *dev = UIDevice.currentDevice;
        [dev setBatteryMonitoringEnabled:YES];
        [self log:[NSString stringWithFormat:@"UIDevice batteryLevel=%.2f state=%ld",
                   dev.batteryLevel, (long)dev.batteryState]];
    }];
}

- (void)tapProbe
{
    [self runBlock:^{
        [self log:@"\n==== IOReport 探测 ===="];
        for (NSString *l in IOReportProbe()) [self log:l];
        [self log:@"\n==== IORegistry 探测 (CLPC/PMGR/PMP) ===="];
        for (NSString *l in RegistryProbe()) [self log:l];
    }];
}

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
