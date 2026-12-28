#import <Foundation/Foundation.h>
#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

// Verified tier over the public krw API.
//
// Same semantics lara-f2 uses in krw_bridge.m:
//   * ds_kread64_checked : up to 8 attempts, a read only counts when two
//     consecutive primitive reads return the same qword.
//   * ds_kwrite64_checked: up to 6 attempts, a write only counts when the
//     readback equals the value; before giving up the original qword is put
//     back so a half-done store never outlives the call.
//
// Every function returns a KRWStatus value (KRWStatusOK == 0).

// Aligned-qword verified read/write.
int krws_kread64(uint64_t address, uint64_t *value);
int krws_kwrite64(uint64_t address, uint64_t value);

// 32-bit helpers are byte shifts over the verified aligned qword.
int krws_kread32(uint64_t address, uint32_t *value);
int krws_kwrite32(uint64_t address, uint32_t value);

// Buffer helpers compose an 8-byte aligned envelope, verify each qword and
// roll back every qword already written when a later one fails.
int krws_kreadbuf(uint64_t address, void *output, size_t size);
int krws_kwritebuf(uint64_t address, const void *input, size_t size);

// Address helpers.
BOOL krws_is_kernel_pointer(uint64_t address);
// 39-bit sign extension, the same PAC/tag normalisation lara-f2 applies in
// krw_norm_ptr / main.m applies in PFNorm. Never branch on a tag byte.
uint64_t krws_strip_pac(uint64_t raw);

// Last error text of the verified tier (mirrors krw_last_error()).
NSString *krws_last_error(void);

NS_ASSUME_NONNULL_END
