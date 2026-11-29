//! The macOS menu-bar item, in two shapes of one executable:
//!
//! * `serve --tray`: the engine, panel and item live in one process. `退出`
//!   sets the engine's own quit flag and stops the run loop, after which `serve`
//!   unwinds the routes and clears the managed hosts section.
//! * `smartvpn tray`: the item lives in the console user's session while the
//!   engine belongs to somebody else — the root daemon, or a hand-run panel.
//!   It owns no capture and no panel: a status poll discovers the published
//!   endpoint and enables `打开设置`, or offers `启动引擎`. `退出` ends only
//!   this process; the engine keeps running.
//!
//! AppKit only answers on the main thread, so [`run`]/[`run_client`] take it for
//! the life of the item; whatever else the process does lives on other threads.
//! `退出` stops the run loop through one event, in both modes.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventModifierFlags, NSEventType,
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObjectProtocol, NSPoint, NSSize, NSString, NSTimer};

/// The two items `serve --tray` holds, in the order it holds them. The test
/// pins them so the wording the human accepts is the wording that ships.
fn menu_titles() -> [&'static str; 2] {
    ["打开设置", "退出"]
}

/// The user-session menu. The middle item exists only while no engine is
/// found, and `退出` says out loud that it closes the item, not the daemon.
fn client_menu_titles() -> [&'static str; 3] {
    ["打开设置", "启动引擎", "退出（仅退出菜单，引擎继续运行）"]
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
/// idle start. In client mode there is no local quit flag to watch; the timer
/// stays for one shared exit path, and the status timer does the useful work.
const QUIT_POLL_SECONDS: f64 = 0.25;

/// How often a user-session item re-reads the published endpoint. A few
/// seconds: an engine that goes away must not leave a stale panel link, but
/// the poll must not turn a menu-bar item into a busy waiter.
const STATUS_POLL_SECONDS: f64 = 3.0;

/// The item asks for the quit once, not on every tick of the poll timer: a
/// second `stop:` after the loop is already unwinding would only repeat the log
/// line and post a second event nobody reads.
static QUIT_HANDLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this item owns the engine (and must stop it on `退出`) or merely
/// watches one (and must leave it alone).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Engine,
    Client,
}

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
            let url = self.ivars().panel_url.borrow().clone();
            let Some(url) = url else {
                eprintln!("tray: no live panel to open");
                return;
            };
            eprintln!("tray: 打开设置 -> {url}");
            let mut child = match std::process::Command::new("/usr/bin/open").arg(&url).spawn() {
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

        /// `启动引擎`: the only item that may touch the machine. It asks for
        /// the one elevation that runs the existing `boot` install/start.
        #[unsafe(method(startEngine:))]
        fn start_engine(&self, _sender: Option<&AnyObject>) {
            if self.ivars().mode != Mode::Client {
                return;
            }
            eprintln!("tray: 启动引擎 — asking for one elevation");
            crate::tray_start_engine();
        }

        /// `退出`: stop the engine when we are it; otherwise stop only this
        /// item and say so.
        #[unsafe(method(quitEngine:))]
        fn quit_engine(&self, _sender: Option<&AnyObject>) {
            self.stop_for_quit("退出");
        }

        /// `/api/quit` and SIGINT/SIGTERM set the engine's flag on whatever
        /// thread heard them. AppKit refuses those threads, so the run loop
        /// asks here, on the main thread, and takes the same way out the menu
        /// does. A client item has no such flag; the poll is harmless there.
        #[unsafe(method(pollQuit:))]
        fn poll_quit(&self, _sender: Option<&AnyObject>) {
            if crate::quit_requested() {
                self.stop_for_quit("the engine was asked to stop elsewhere");
            }
        }

        /// The user-session status refresh: re-discover the endpoint, drop a
        /// dead panel URL at once, and move the enabled state with it. Only
        /// transitions are logged, so an idling menu bar stays quiet.
        #[unsafe(method(pollStatus:))]
        fn poll_status(&self, _sender: Option<&AnyObject>) {
            if self.ivars().mode != Mode::Client {
                return;
            }
            let found = crate::discover_panel_url();
            {
                let mut url = self.ivars().panel_url.borrow_mut();
                if *url == found {
                    return;
                }
                *url = found.clone();
            }
            log_discovery(found.as_deref());
            if let Some(open) = self.ivars().open_item.borrow().as_deref() {
                open.setEnabled(found.is_some());
            }
            if let Some(start) = self.ivars().start_item.borrow().as_deref() {
                start.setEnabled(found.is_none());
            }
        }
    }

    unsafe impl NSObjectProtocol for TrayActions {}
);

struct TrayIvars {
    /// Which lifetime this item owns: its own engine, or a foreign one.
    mode: Mode,
    /// `http://127.0.0.1:<port>/#t=<token>`, or `None` when no live engine is
    /// published. The AppKit actions read it on the main thread only.
    panel_url: RefCell<Option<String>>,
    /// Kept so the status poll can enable/disable the two dependent items.
    open_item: RefCell<Option<Retained<NSMenuItem>>>,
    start_item: RefCell<Option<Retained<NSMenuItem>>>,
    /// The main-thread proof from `run`: both commands answer on the main
    /// thread, because AppKit dispatches menu actions there.
    mtm: MainThreadMarker,
}

impl TrayActions {
    fn new(mtm: MainThreadMarker, mode: Mode, panel_url: Option<String>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(TrayIvars {
            mode,
            panel_url: RefCell::new(panel_url),
            open_item: RefCell::new(None),
            start_item: RefCell::new(None),
            mtm,
        });
        // NSObject's `init`, which touches none of our ivars: writing them
        // first and initializing second is the whole handshake.
        unsafe { msg_send![super(this), init] }
    }

    /// The one way out of the item: stop the run loop, and — only when this
    /// process is the engine — set the flag its teardown reads.
    ///
    /// `stop:` only lands when the run loop comes around again, and an idle
    /// menu-bar item has no other event to bring it around: the exit would wait
    /// for the user's next click. One empty application-defined event is that
    /// wake-up — `run` returns, and (in engine mode) `serve` takes over.
    fn stop_for_quit(&self, why: &str) {
        if QUIT_HANDLED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if self.ivars().mode == Mode::Engine {
            eprintln!("tray: {why} — stopping the engine");
            // SAFETY: an atomic store from the main thread; the same flag
            // `/api/quit` and the signal handler set.
            crate::request_quit();
        } else {
            eprintln!("tray: {why} — closing the menu only; the engine keeps running");
        }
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

/// One line per discovery result worth reporting. Called at startup and on
/// every state change, never on unchanged poll ticks.
fn log_discovery(url: Option<&str>) {
    match url {
        Some(_) => eprintln!("tray: engine found — 打开设置 is enabled"),
        None => eprintln!("tray: no engine found — 启动引擎 is available"),
    }
}

/// `serve --tray`: the panel URL belongs to this process, so no discovery is
/// needed and the item owns the engine's lifetime.
pub fn run(panel_url: String) {
    run_inner(Mode::Engine, Some(panel_url));
}

/// `smartvpn tray`: a user-session item for whatever engine is published.
pub fn run_client() {
    eprintln!("tray: user-session mode (no capture or panel in this process)");
    let found = crate::discover_panel_url();
    log_discovery(found.as_deref());
    run_inner(Mode::Client, found);
}

/// Add one item with our own target and selector; automatic enabling would
/// only re-check what the status poll just set.
unsafe fn add_item(
    menu: &NSMenu,
    target: &AnyObject,
    title: &str,
    selector: objc2::runtime::Sel,
) -> Retained<NSMenuItem> {
    let item = menu.addItemWithTitle_action_keyEquivalent(
        &NSString::from_str(title),
        Some(selector),
        &NSString::new(),
    );
    // SAFETY: `target` is a `TrayActions`, which responds to every selector
    // passed here with the signature AppKit sends.
    item.setTarget(Some(target));
    item
}

fn run_inner(mode: Mode, panel_url: Option<String>) {
    let mtm = MainThreadMarker::new().expect(
        "the menu-bar item must start on the main thread: NSStatusItem and \
         NSApplication are main-thread objects, and AppKit refuses them elsewhere",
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

    let actions = TrayActions::new(mtm, mode, panel_url);
    // The menu keeps its target weakly, so this strong reference is what keeps
    // the actions alive; `app.run()` below does not return until the item is
    // finished, so it lives as long as the item does.
    let target: Retained<AnyObject> = actions.clone().into_super().into_super();

    let menu = NSMenu::new(mtm);
    menu.setTitle(&NSString::from_str("SmartVPN"));
    menu.setAutoenablesItems(false);
    unsafe {
        match mode {
            Mode::Engine => {
                let [open_title, quit_title] = menu_titles();
                let open = add_item(&menu, &target, open_title, sel!(openSettings:));
                let _quit = add_item(&menu, &target, quit_title, sel!(quitEngine:));
                *actions.ivars().open_item.borrow_mut() = Some(open);
            }
            Mode::Client => {
                let [open_title, start_title, quit_title] = client_menu_titles();
                let open = add_item(&menu, &target, open_title, sel!(openSettings:));
                let start = add_item(&menu, &target, start_title, sel!(startEngine:));
                let _quit = add_item(&menu, &target, quit_title, sel!(quitEngine:));
                let enabled = actions.ivars().panel_url.borrow().is_some();
                open.setEnabled(enabled);
                start.setEnabled(!enabled);
                *actions.ivars().open_item.borrow_mut() = Some(open);
                *actions.ivars().start_item.borrow_mut() = Some(start);
            }
        }
        // The 0.25 s poll: the engine-mode quit flag, and the same exit path
        // for both modes. Retained by the run loop for the item's whole life.
        let _quit_timer = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
            QUIT_POLL_SECONDS,
            &target,
            sel!(pollQuit:),
            None,
            true,
        );
        // A foreign engine can disappear at any time; this is what keeps the
        // panel link honest. Only the client item has anything to refresh.
        let _status_timer = (mode == Mode::Client).then(|| {
            NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                STATUS_POLL_SECONDS,
                &target,
                sel!(pollStatus:),
                None,
                true,
            )
        });
    }
    // A menu on the item, rather than a button action: a click opens it, and a
    // right-click does too, which is what the Windows tray does.
    item.setMenu(Some(&menu));

    app.run();
    // `退出` stops this loop. The engine-mode item leaves the shutdown to
    // `serve`; the client item simply leaves the engine where it was.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_menu_is_exactly_open_and_quit_in_that_order() {
        assert_eq!(menu_titles(), ["打开设置", "退出"]);
    }

    #[test]
    fn the_user_session_menu_offers_start_and_a_quit_that_disclaims_it() {
        let titles = client_menu_titles();
        assert_eq!(&titles[..2], ["打开设置", "启动引擎"]);
        assert!(titles[2].starts_with("退出"), "{:?}", titles[2]);
        assert!(titles[2].contains("引擎继续运行"), "{:?}", titles[2]);
    }
}
