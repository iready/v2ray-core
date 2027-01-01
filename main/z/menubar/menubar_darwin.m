//go:build darwin && cgo

#import <Cocoa/Cocoa.h>
#include "menubar_darwin.h"

@interface RocketMenubarController : NSObject <NSMenuDelegate>
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenuItem *statusSummaryItem;
@property (nonatomic, strong) NSMenuItem *openConsoleItem;
@property (nonatomic, strong) NSMenuItem *tunToggleItem;
@property (nonatomic, strong) NSMenuItem *reconnectItem;
@property (nonatomic, strong) NSMenuItem *serviceRestartItem;
@property (nonatomic, strong) NSMenuItem *quitItem;
@end

static RocketMenubarController *gController = nil;

@implementation RocketMenubarController

- (void)setup {
    NSStatusBar *bar = [NSStatusBar systemStatusBar];
    self.statusItem = [bar statusItemWithLength:NSVariableStatusItemLength];

    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Rocket"];
    menu.autoenablesItems = NO;
    menu.delegate = self;

    self.statusSummaryItem = [[NSMenuItem alloc] initWithTitle:@"Rocket: 检测中..." action:nil keyEquivalent:@""];
    self.statusSummaryItem.enabled = NO;
    [menu addItem:self.statusSummaryItem];

    self.openConsoleItem = [[NSMenuItem alloc] initWithTitle:@"打开控制台" action:@selector(onOpenConsole:) keyEquivalent:@""];
    self.openConsoleItem.target = self;
    [menu addItem:self.openConsoleItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.tunToggleItem = [[NSMenuItem alloc] initWithTitle:@"开启 TUN" action:@selector(onToggleTun:) keyEquivalent:@""];
    self.tunToggleItem.target = self;
    self.tunToggleItem.enabled = NO;
    [menu addItem:self.tunToggleItem];

    self.reconnectItem = [[NSMenuItem alloc] initWithTitle:@"重新连接" action:@selector(onReconnect:) keyEquivalent:@""];
    self.reconnectItem.target = self;
    self.reconnectItem.enabled = NO;
    [menu addItem:self.reconnectItem];

    self.serviceRestartItem = [[NSMenuItem alloc] initWithTitle:@"启动 Rocket 服务" action:@selector(onServiceRestart:) keyEquivalent:@""];
    self.serviceRestartItem.target = self;
    [menu addItem:self.serviceRestartItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.quitItem = [[NSMenuItem alloc] initWithTitle:@"隐藏菜单栏图标" action:@selector(onQuit:) keyEquivalent:@""];
    self.quitItem.target = self;
    [menu addItem:self.quitItem];

    self.statusItem.menu = menu;
    [self applyState:0 statusText:@"Rocket: 检测中..." tooltip:@"Rocket" tunEnabled:0 canToggleTun:0 canReconnect:0 running:0];
}

- (void)menuWillOpen:(NSMenu *)menu {
    (void)menu;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        goMenubarRefreshNow();
    });
}

- (void)dispatchAction:(int)action {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        goMenubarAction(action);
    });
}

- (void)onOpenConsole:(id)sender { (void)sender; [self dispatchAction:1]; }
- (void)onToggleTun:(id)sender { (void)sender; [self dispatchAction:2]; }
- (void)onReconnect:(id)sender { (void)sender; [self dispatchAction:3]; }
- (void)onServiceRestart:(id)sender { (void)sender; [self dispatchAction:4]; }
- (void)onQuit:(id)sender { (void)sender; [self dispatchAction:5]; }

- (void)applyState:(int)state
        statusText:(NSString *)statusText
           tooltip:(NSString *)tooltip
        tunEnabled:(int)tunEnabled
      canToggleTun:(int)canToggleTun
      canReconnect:(int)canReconnect
           running:(int)running {
    NSStatusBarButton *btn = self.statusItem.button;
    if (btn != nil) {
        NSString *symbolName = @"exclamationmark.triangle";
        if (state == 3) {
            symbolName = @"paperplane.fill";
        } else if (state == 2) {
            symbolName = @"paperplane";
        }
        NSImage *img = nil;
        if (@available(macOS 11.0, *)) {
            img = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:@"Rocket"];
        }
        if (img != nil) {
            [img setTemplate:YES];
            btn.image = img;
            btn.title = @"";
        } else {
            btn.image = nil;
            btn.title = (state == 3) ? @"R*" : (state == 2 ? @"R" : @"R!");
        }
        btn.toolTip = tooltip ?: @"Rocket";
    }

    self.statusSummaryItem.title = statusText ?: @"Rocket";
    self.tunToggleItem.title = tunEnabled ? @"关闭 TUN" : @"开启 TUN";
    self.tunToggleItem.enabled = (canToggleTun != 0);
    self.reconnectItem.enabled = (canReconnect != 0);
    self.serviceRestartItem.title = running ? @"重启 Rocket 服务" : @"启动 Rocket 服务";
    self.serviceRestartItem.enabled = YES;
}

@end

void rocketMenubarRun(int adminPort) {
    (void)adminPort;
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        gController = [[RocketMenubarController alloc] init];
        [gController setup];
        [NSApp run];
    }
}

void rocketMenubarUpdate(int state, const char *statusText, const char *tooltip, int tunEnabled, int canToggleTun, int canReconnect, int running) {
    NSString *st = statusText ? [NSString stringWithUTF8String:statusText] : @"Rocket";
    NSString *tt = tooltip ? [NSString stringWithUTF8String:tooltip] : @"Rocket";
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gController != nil) {
            [gController applyState:state
                         statusText:st
                            tooltip:tt
                         tunEnabled:tunEnabled
                       canToggleTun:canToggleTun
                       canReconnect:canReconnect
                            running:running];
        }
    });
}

void rocketMenubarTerminate(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp terminate:nil];
    });
}
