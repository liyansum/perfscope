// ps_jinsb_stubs.m — stubs for jinsb parts not ported: the JavaScript tweak
// runtime (Script.m), the source store (Sources.m) and Cylinder options.
#import <Foundation/Foundation.h>

void script_start_all(void) {}
BOOL script_start(NSString *identifier) { (void)identifier; return NO; }
void script_set_active(NSString *identifier, BOOL active) { (void)identifier; (void)active; }
BOOL script_is_running(NSString *identifier) { (void)identifier; return NO; }
NSString *script_eval(NSString *code) { (void)code; return nil; }

NSArray<NSDictionary *> *sources_prefs_schema(NSString *identifier) { (void)identifier; return nil; }

NSArray<NSString *> *jinsb_cylinder_options(void) { return @[ @"Cube" ]; }

// Cylinder_Tweak.s branches to jinsb_cylinder_start (Cylinder/CylinderDriver.m upstream, not ported).
void jinsb_cylinder_start(void) {}
