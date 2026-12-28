// ps_krw_compat.h — PerfScope side of the lara-f2 engine (libkrw).
#ifndef PS_KRW_COMPAT_H
#define PS_KRW_COMPAT_H

#import <Foundation/Foundation.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Initialise the lara-f2 stack: signed profile -> krw_init -> selftest.
// Returns 0 on success. On failure *errorOut (if non-NULL) receives text.
int ps_lara_init(char *errorOut, unsigned long errorCap);

// RemoteCall (TaskRop) on a named process (e.g. "SpringBoard").
// Returns 0 on success; a handle is stored for later /rc commands.
int ps_lara_rc_init(const char *processName, char *errorOut, unsigned long errorCap);
void ps_lara_rc_destroy(void);
int ps_lara_rc_ready(void);

// Remote call a libc function (resolved in our process via dlsym; the dyld
// shared cache puts it at the same address in the target process).
// args: up to 8 uint64 values. Returns 0 on success (*retOut = return value).
int ps_lara_rc_call(const char *fn, const uint64_t *args, int nargs,
                    uint64_t *retOut, char *errorOut, unsigned long errorCap);

// Run `system(cmd)` inside the RemoteCall target (SpringBoard): allocates a
// remote buffer with mmap, writes the string, calls system(), munmaps.
int ps_lara_rc_system(const char *cmd, uint64_t *retOut,
                      char *errorOut, unsigned long errorCap);

// Diagnostics: profile/cache state (no init attempt).
NSString *ps_lara_diag(void);

// Lifecycle: ds_is_ready() / ds_fini() (restores the kernel socket carrier).
int ps_lara_ready(void);
void ps_lara_shutdown(void);
NSString *ps_lara_trace(void);
void ps_trace_mark(const char *msg);


// RemoteCall overlay in SpringBoard (floating animated image window).
int ps_lara_rcui_show(NSArray *paths, double x, double y, double w, double h, char *err, unsigned long cap);
int ps_lara_rcui_hide(void);
int ps_lara_rcui_remove(void);

#ifdef __cplusplus
}
#endif

#endif
