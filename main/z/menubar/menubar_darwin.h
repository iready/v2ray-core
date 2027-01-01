#ifndef ROCKET_MENUBAR_DARWIN_H
#define ROCKET_MENUBAR_DARWIN_H

#ifdef __cplusplus
extern "C" {
#endif

// state:
// 0 = stopped / unreachable
// 1 = disconnected / not ready
// 2 = connected, TUN off
// 3 = connected, TUN on
void rocketMenubarRun(int adminPort);
void rocketMenubarUpdate(int state, const char *statusText, const char *tooltip, int tunEnabled, int canToggleTun, int canReconnect, int running);
void rocketMenubarTerminate(void);

extern void goMenubarAction(int action);
extern void goMenubarRefreshNow(void);

#ifdef __cplusplus
}
#endif

#endif
