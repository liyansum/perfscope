// ps_jinsb.h — jinsb injector (Inject.m/Pump.m) on PerfScope's lara-f2 krw.
#ifndef PS_JINSB_H
#define PS_JINSB_H
#import <Foundation/Foundation.h>

// Runs inject_bootstrap(): needs the krw session (/init) alive. Returns 0 when
// the call pumps (main queue + background queue) are ready on SpringBoard.
int ps_fish_bootstrap(void);
int ps_fish_ready(void);          // 1 once bootstrap returned 0

// Floating animated overlay in SpringBoard, built with pump calls on its main queue.
int ps_fish_show(NSArray *paths, double x, double y, double w, double h,
                 char *err, unsigned long cap);
int ps_fish_hide(void);
int ps_fish_remove(void);
#endif
