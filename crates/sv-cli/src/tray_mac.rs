//! The macOS menu-bar item: the user-facing half of `serve --tray`.
//!
//! `serve --tray` keeps the engine, the panel and this item in one process, so
//! this module owns no engine, no routes and no terminal of its own. It shows
//! one glyph and two commands: `打开设置` hands the panel URL to `/usr/bin/open`
//! (the default browser renders the page; this process never does), and `退出`
//! asks the engine to stop the same way a CLI stop or `/api/quit` does.
//!
//! AppKit only answers on the main thread, and that thread is where `main`'s
//! async entry point runs, so [`run`] takes it for the life of the engine: the
//! control listener, the relay and the endpoint maintenance all live on threads
//! of their own. When `退出` runs — from the menu, or from the engine's quit
//! flag set by `/api/quit` (or by SIGINT/SIGTERM, which a TUN run routes into
//! that same flag) — the item sets the flag and stops the AppKit run loop.
//! `run` then returns to `serve`, whose one teardown path unwinds the routes,
//! clears the managed hosts section and leaves the process (which is what drops
//! the engine lock). Nothing here reaches for the machine directly.

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventModifierFlags, NSEventType,
    NSImage, NSMenu, NSStatusBar, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObjectProtocol, NSPoint, NSSize, NSString, NSTimer};

/// The two items the menu holds, in the order it holds them. `run` builds from
/// this and the test pins it, so the wording the human accepts is the wording
/// that ships. It is the same pair the Windows tray shows.
fn menu_titles() -> [&'static str; 2] {
    ["打开设置", "退出"]
}

/// The SF Symbol the menu bar shows. A symbol is a line glyph, so
/// `setTemplate(true)` is honest: the bar paints it light or dark to match.
const TRAY_SYMBOL: &str = "network";

/// The glyph box in points. 18pt is what a current menu bar hands out, and a
/// vector symbol stays crisp at 2x.
const TRAY_POINTS: f64 = 18.0;

/// How often the item asks whether the engine was told to stop somewhere else
/// (`/api/quit`, or a signal on a TUN run). Short enough that the icon never
/// outlives the engine by more than a blink, long enough to cost nothing on an
/// idle start.
const QUIT_POLL_SECONDS: f64 = 0.25;

/// The item asks for the quit once, not on every tick of the poll timer: a
/// second `stop:` after the loop is already unwinding would only repeat the log
/// line and post a second event nobody reads.
static QUIT_HANDLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

define_class!(
    // SAFETY: the superclass NSObject has no subclassing requirement, and
    // `TrayActions` does not implement `Drop` (the ivars are dropped by
    // `DefinedClass`).
    #[unsafe(super(NSObject))]
    #[name = "SmartVPNTrayActions"]
    #[ivars = TrayIvars]
    struct TrayActions;

    impl TrayActions {
        /// `打开设置`: the default browser shows the panel. This process never
        /// renders it, so it never needs a webview or a window of its own.
        #[unsafe(method(openSettings:))]
        fn open_settings(&self, _sender: Option<&AnyObject>) {
            let url = self.ivars().panel_url.as_str();
            let mut child = match std::process::Command::new("/usr/bin/open").arg(url).spawn() {
                Ok(child) => child,
                Err(e) => {
                    eprintln!("tray: /usr/bin/open {url}: {e}");
                    return;
                }
            };
            // Reap it on a detached thread: this process runs for days, and a
            // child nobody waits for stays a zombie forever. `/usr/bin/open`
            // exits as soon as the browser has the URL, so the thread does too.
            std::thread::spawn(move || {
                if let Err(e) = child.wait() {
                    eprintln!("tray: cannot wait for /usr/bin/open: {e}");
                }
            });
        }

        /// `退出`: set the engine's quit flag and stop the run loop. `serve`
        /// then runs the same teardown a CLI stop does; this item does not
        /// touch routes, hosts or the lock.
        #[unsafe(method(quitEngine:))]
        fn quit_engine(&self, _sender: Option<&AnyObject>) {
            self.stop_for_quit("退出");
        }

        /// `/api/quit` and SIGINT/SIGTERM set the engine's flag on whatever
        /// thread heard them. AppKit refuses those threads, so the run loop
        /// asks here, on the main thread, and takes the same way out the menu
        /// does.
        #[unsafe(method(pollQuit:))]
        fn poll_quit(&self, _sender: Option<&AnyObject>) {
            if crate::quit_requested() {
                self.stop_for_quit("the engine was asked to stop elsewhere");
            }
        }
    }

    unsafe impl NSObjectProtocol for TrayActions {}
);

struct TrayIvars {
    /// `http://127.0.0.1:<port>/#t=<token>`: the panel this engine published at
    /// startup, token included, so a click opens the live page.
    panel_url: String,
    /// The main-thread proof from `run`: both commands answer on the main
    /// thread, because AppKit dispatches menu actions there.
    mtm: MainThreadMarker,
}

impl TrayActions {
    fn new(mtm: MainThreadMarker, panel_url: String) -> Retained<Self> {
        let this = Self::alloc().set_ivars(TrayIvars { panel_url, mtm });
        // NSObject's `init`, which touches none of our ivars: writing them
        // first and initializing second is the whole handshake.
        unsafe { msg_send![super(this), init] }
    }

    /// The one way out of the item: the engine's own quit flag plus a stopped
    /// run loop. `serve` reads the flag in its teardown and does the rest.
    ///
    /// `stop:` only lands when the run loop comes around again, and an idle
    /// menu-bar item has no other event to bring it around: the exit would wait
    /// for the user's next click. One empty application-defined event is that
    /// wake-up — `run` returns, and the engine's teardown takes over.
    fn stop_for_quit(&self, why: &str) {
        if QUIT_HANDLED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        eprintln!("tray: {why} — stopping the engine");
        // SAFETY: an atomic store from the main thread; the same flag
        // `/api/quit` and the signal handler set.
        crate::request_quit();
        let app = NSApplication::sharedApplication(self.ivars().mtm);
        app.stop(None);
        if let Some(event) =
            NSEvent::otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2(
                NSEventType::ApplicationDefined,
                NSPoint { x: 0.0, y: 0.0 },
                NSEventModifierFlags::empty(),
                0.0,
                0,
                None,
                0,
                0,
                0,
            )
        {
            app.postEvent_atStart(&event, true);
        }
    }
}

/// The menu-bar glyph: an SF Symbol as a template image. `None` on a system
/// with no symbol catalog, which is why the caller falls back to a text title —
/// a menu-bar slot the user cannot find would be worse than a word.
fn tray_image() -> Option<Retained<NSImage>> {
    let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(TRAY_SYMBOL),
        Some(&NSString::from_str("SmartVPN")),
    )?;
    image.setTemplate(true);
    image.setSize(NSSize {
        width: TRAY_POINTS,
        height: TRAY_POINTS,
    });
    Some(image)
}

/// Run the menu-bar item until the engine stops. `panel_url` is the live panel
/// this same process published — the token is already in it, so no file has to
/// be read here.
pub fn run(panel_url: String) {
    let mtm = MainThreadMarker::new().expect(
        "--tray must start on the main thread: NSStatusItem and NSApplication \
         are main-thread objects, and AppKit refuses them elsewhere",
    );
    let app = NSApplication::sharedApplication(mtm);
    // Accessory: menu-bar only. No Dock tile, no window, no main menu. The
    // bundle's `LSUIElement` says the same thing before this process exists.
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let bar = NSStatusBar::systemStatusBar();
    let item = bar.statusItemWithLength(NSVariableStatusItemLength);
    if let Some(button) = item.button(mtm) {
        match tray_image() {
            Some(image) => button.setImage(Some(&image)),
            None => button.setTitle(&NSString::from_str("SmartVPN")),
        }
    }

    let actions = TrayActions::new(mtm, panel_url);
    // The menu keeps its target weakly, so this strong reference is what keeps
    // the actions alive; `app.run()` below does not return until the item is
    // finished, so it lives as long as the item does.
    let target: Retained<AnyObject> = actions.clone().into_super().into_super();

    let menu = NSMenu::new(mtm);
    menu.setTitle(&NSString::from_str("SmartVPN"));
    // Both items carry our own target and selector; automatic enabling would
    // only re-check what we just set.
    menu.setAutoenablesItems(false);
    let [open_title, quit_title] = menu_titles();
    unsafe {
        let open = menu.addItemWithTitle_action_keyEquivalent(
            &NSString::from_str(open_title),
            Some(sel!(openSettings:)),
            &NSString::new(),
        );
        // SAFETY: `target` is a `TrayActions`, which responds to
        // `openSettings:` with the signature AppKit sends.
        open.setTarget(Some(&*target));
        let quit = menu.addItemWithTitle_action_keyEquivalent(
            &NSString::from_str(quit_title),
            Some(sel!(quitEngine:)),
            &NSString::new(),
        );
        // SAFETY: as above, for `quitEngine:`.
        quit.setTarget(Some(&*target));
        // Retained by the run loop, never invalidated: the process outlives the
        // item, so a timer that stops when the item does would lose the one
        // thread that can hear an external quit. The binding is kept anyway so
        // the timer is not released before `app.run()` ever starts.
        let _timer = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
            QUIT_POLL_SECONDS,
            &target,
            sel!(pollQuit:),
            None,
            true,
        );
    }
    // A menu on the item, rather than a button action: a click opens it, and a
    // right-click does too, which is what the Windows tray does.
    item.setMenu(Some(&menu));

    app.run();
    // `退出` stops this loop; `serve` now owns the shutdown. Reaching here any
    // other way (the window server pulling the item, for instance) still runs
    // that teardown, which is the only safe state to leave from.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_is_exactly_open_and_quit_in_that_order() {
        assert_eq!(menu_titles(), ["打开设置", "退出"]);
    }
}
