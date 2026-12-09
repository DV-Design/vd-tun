#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

extern void goWindowQuit(void);
extern void goOpenURL(char *);

@interface VDWin : NSObject <NSWindowDelegate, WKUIDelegate, WKNavigationDelegate>
@property(strong) NSWindow *win;
@property(strong) WKWebView *web;
@end

static VDWin *vd;
static volatile int made;

static void accessory(void) {
	[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

@implementation VDWin
- (BOOL)windowShouldClose:(NSWindow *)w {
	[w orderOut:nil]; // to the menu bar; the page keeps its state
	accessory();
	return NO;
}
- (void)webViewDidClose:(WKWebView *)wv { // the page closed itself (stale window, app restarting)
	[self.win orderOut:nil];
	accessory();
}
// anything that is not the local page opens in the default browser
- (void)webView:(WKWebView *)wv decidePolicyForNavigationAction:(WKNavigationAction *)a
    decisionHandler:(void (^)(WKNavigationActionPolicy))h {
	NSURL *u = a.request.URL;
	if ([u.host isEqualToString:@"127.0.0.1"] || [u.scheme isEqualToString:@"about"]) {
		h(WKNavigationActionPolicyAllow);
		return;
	}
	if (u) [[NSWorkspace sharedWorkspace] openURL:u];
	h(WKNavigationActionPolicyCancel);
}
- (WKWebView *)webView:(WKWebView *)wv createWebViewWithConfiguration:(WKWebViewConfiguration *)c
    forNavigationAction:(WKNavigationAction *)a windowFeatures:(WKWindowFeatures *)f {
	if (a.request.URL) [[NSWorkspace sharedWorkspace] openURL:a.request.URL];
	return nil;
}
- (void)quit:(id)sender { goWindowQuit(); }
- (void)hideWin:(id)sender {
	[self.win orderOut:nil];
	accessory();
}
- (void)handleURL:(NSAppleEventDescriptor *)e withReply:(NSAppleEventDescriptor *)r {
	NSString *s = [[e paramDescriptorForKeyword:keyDirectObject] stringValue];
	if (s) goOpenURL((char *)[s UTF8String]);
}
@end

static NSMenuItem *item(NSString *t, SEL a, NSString *k, id target) {
	NSMenuItem *i = [[NSMenuItem alloc] initWithTitle:t action:a keyEquivalent:k];
	if (target) i.target = target;
	return i;
}

// the menu bar while the window is open: Quit / Hide, Edit (Cmd+C, Cmd+V... work in the page), Window
static void menus(NSString *quit, NSString *hide, NSString *edit, NSString *win) {
	NSMenu *bar = [NSMenu new];
	NSMenuItem *appItem = [NSMenuItem new];
	NSMenu *appMenu = [NSMenu new];
	[appMenu addItem:item(hide, @selector(hideWin:), @"w", vd)];
	[appMenu addItem:[NSMenuItem separatorItem]];
	[appMenu addItem:item(quit, @selector(quit:), @"q", vd)];
	appItem.submenu = appMenu;
	[bar addItem:appItem];
	NSMenuItem *editItem = [NSMenuItem new];
	NSMenu *em = [[NSMenu alloc] initWithTitle:edit];
	[em addItem:item(@"Undo", @selector(undo:), @"z", nil)];
	[em addItem:item(@"Redo", @selector(redo:), @"Z", nil)];
	[em addItem:[NSMenuItem separatorItem]];
	[em addItem:item(@"Cut", @selector(cut:), @"x", nil)];
	[em addItem:item(@"Copy", @selector(copy:), @"c", nil)];
	[em addItem:item(@"Paste", @selector(paste:), @"v", nil)];
	[em addItem:item(@"Select All", @selector(selectAll:), @"a", nil)];
	editItem.submenu = em;
	[bar addItem:editItem];
	NSMenuItem *winItem = [NSMenuItem new];
	NSMenu *wm = [[NSMenu alloc] initWithTitle:win];
	[wm addItem:item(@"Minimize", @selector(performMiniaturize:), @"m", nil)];
	winItem.submenu = wm;
	[bar addItem:winItem];
	NSApp.mainMenu = bar;
}

void vdShow(const char *url, const char *quit, const char *hide, const char *edit, const char *win) {
	NSString *u = [NSString stringWithUTF8String:url];
	NSString *q = [NSString stringWithUTF8String:quit], *h = [NSString stringWithUTF8String:hide];
	NSString *e = [NSString stringWithUTF8String:edit], *w = [NSString stringWithUTF8String:win];
	made = 1;
	dispatch_async(dispatch_get_main_queue(), ^{
		if (!vd) vd = [VDWin new];
		if (!vd.win) {
			WKWebViewConfiguration *c = [WKWebViewConfiguration new];
			NSRect r = NSMakeRect(0, 0, 460, 780);
			vd.win = [[NSWindow alloc] initWithContentRect:r
			                                     styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
			                                               NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
			                                       backing:NSBackingStoreBuffered
			                                         defer:NO];
			vd.win.title = @"VD-TUN";
			vd.win.minSize = NSMakeSize(380, 520);
			vd.win.releasedWhenClosed = NO;
			vd.win.delegate = vd;
			vd.win.frameAutosaveName = @"VD-TUN main";
			vd.web = [[WKWebView alloc] initWithFrame:r configuration:c];
			vd.web.UIDelegate = vd;
			vd.web.navigationDelegate = vd;
			vd.web.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
			vd.win.contentView = vd.web;
			if (![vd.win setFrameUsingName:@"VD-TUN main"]) [vd.win center];
		}
		menus(q, h, e, w);
		if (u.length) [vd.web loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:u]]];
		[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
		[vd.win makeKeyAndOrderFront:nil];
		[NSApp activateIgnoringOtherApps:YES];
	});
}

int vdHasWindow(void) { return made; }

void vdHide(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (vd) [vd.win orderOut:nil];
	});
}

void vdInstallURLHandler(void) {
	// before the run loop starts (main thread): a link that launched the app is delivered too
	if (!vd) vd = [VDWin new];
	[[NSAppleEventManager sharedAppleEventManager] setEventHandler:vd
	                                                   andSelector:@selector(handleURL:withReply:)
	                                                 forEventClass:kInternetEventClass
	                                                    andEventID:kAEGetURL];
}
