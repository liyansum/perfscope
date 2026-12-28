#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Memory-only root shell.
//
// Nothing in here writes to the filesystem. Elevation is an in-place write of
// the process's own ucred uid/gid fields (saved and restorable by
// rs_root_drop()); a reboot, an app relaunch or rs_root_drop() clears it.
// Children spawned while elevated inherit the same ucred, so the shell is a
// real uid-0 process. No plist, no daemon, no persistence.

// Walk allproc -> proc_ro -> ucred for this process and zero the uid/gid
// cluster. Returns a one-line result; `detail` may carry extra evidence.
NSString *rs_root_elevate(NSString **_Nullable detail);
// Put the original uid/gid values back and confirm getuid() != 0 again.
NSString *rs_root_drop(void);
// "uid=0 euid=0 ..." plus the located kernel pointers, or the reason.
NSString *rs_status(void);

// Run one command with stdout+stderr captured. *exitStatus gets WEXITSTATUS
// (128+signal if killed, -1 if it could not be started).
NSString *rs_run_command(NSString *command,
                         int *_Nullable exitStatus,
                         NSTimeInterval timeout);

// Interactive shell on 127.0.0.1:<port> (default 8902): every accepted
// connection gets a /bin/sh whose stdio is the socket.
BOOL rs_shell_listen(uint16_t port, NSString **_Nullable error);
void rs_shell_close(void);

NS_ASSUME_NONNULL_END
