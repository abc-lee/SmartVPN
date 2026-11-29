//! The macOS menu-bar item: `打开设置` and `退出`, nothing else. It exists in
//! one binary and two shapes, decided by this process's privilege:
//!
//! * `serve --tray` — this process is the engine as well (a root or setuid
//!   launch). `退出` sets the engine's own quit flag and stops the run loop;
//!   `serve` then unwinds the routes, clears the managed hosts section and drops
//!   the engine lock.
//! * A user launch — this process is only the GUI, and the engine is the
//!   elevated child the one authorization started. `退出` stops that child
//!   through the verified stop path, waits for it to be gone, and only then
//!   closes the item. A dismissed dialog starts nothing and closes nothing: the
//!   launch simply exits.
//!
//! AppKit only answers on the main thread, so [`run`]/[`run_client`] take it for
//! the life of the item. The authorization dialog and the wait for the engine
//! to publish therefore live on other threads and report back through statics
//! the main thread reads on its poll timer.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventModifierFlags, NSEventType,
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObjectProtocol, NSPoint, NSSize, NSString, NSTimer};

/// The two items the app holds, in the order it holds them — in both shapes.
/// The test pins them so the wording the human accepts is the wording that
/// ships, and so no build can quietly grow a row that starts something.
fn menu_titles() -> [&'static str; 2] {
    ["打开设置", "退出"]
}

/// The SF Symbol the menu bar shows. A symbol is a line glyph, so
/// `setTemplate(true)` is honest: the bar paints it light or dark to match.
const TRAY_SYMBOL: &str = "network";

/// The glyph box in points. 18pt is what a current menu bar hands out, and a
/// vector symbol stays crisp at 2x.
const TRAY_POINTS: f64 = 18.0;

/// How often the item checks what another thread decided: the engine's quit
/// flag in engine mode, the "stop finished, you may close" flag in client mode.
/// Short enough that the icon never outlives its engine by more than a blink.
const POLL_SECONDS: f64 = 0.25;

/// How often the client item re-reads the published endpoint. A few seconds: a
/// dead engine must not leave a stale panel link, and a menu-bar item is not a
/// busy waiter.
const STATUS_POLL_SECONDS: f64 = 3.0;

/// How long the client waits, after the authorization came back, for the engine
/// to publish its endpoint. The elevated start is a process launch plus the
/// adapter coming up; past this the launch says so instead of going quiet.
const ENGINE_WAIT: Duration = Duration::from_secs(30);

/// The pause between those endpoint looks. Half a second: the engine's publish
/// is a file write, so this only has to be shorter than a blink.
const ENGINE_POLL: Duration = Duration::from_millis(500);

/// The item asks for the quit once, not on every tick of the poll timer: a
/// second stop after the loop is already unwinding would only repeat the log
/// line and post a second event nobody reads.
static QUIT_HANDLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by the client's stop thread once the engine is really gone: the point
/// at which closing the menu-bar item stops being a lie.
static CLIENT_EXIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What the item owns: the engine in this process, or a child it must stop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Engine,
    Client,
}

/// What the client's launch does about the engine, from the one fact it can see
/// before asking: is one already publishing?
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ClientStart {
    /// An engine answers already — show its settings, start nothing.
    Attach,
    /// Nothing is running: the one authorization is the way in.
    Ask,
}

fn decide_client_start(engine_live: bool) -> ClientStart {
    if engine_live {
        ClientStart::Attach
    } else {
        ClientStart::Ask
    }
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
            crate::open_url(&url);
        }

        /// `退出`: the one way out, and the two shapes answer it differently.
        #[unsafe(method(quitEngine:))]
        fn quit_engine(&self, _sender: Option<&AnyObject>) {
            match self.ivars().mode {
                // The engine is this process: set the flag `/api/quit` sets and
                // let `serve` run its own teardown.
                Mode::Engine => self.stop_self("退出"),
                // The engine is somebody else's process: stop it first, on a
                // thread, and only close the item once it is really gone.
                Mode::Client => self.stop_child_then_exit("退出"),
            }
        }

        /// `/api/quit` and SIGINT/SIGTERM set the engine's flag on whatever
        /// thread heard them; a client has no such flag and instead waits for
        /// its stop thread. AppKit refuses those threads, so the run loop asks
        /// here, on the main thread, and takes the same way out the menu does.
        #[unsafe(method(pollQuit:))]
        fn poll_quit(&self, _sender: Option<&AnyObject>) {
            match self.ivars().mode {
                Mode::Engine if crate::quit_requested() => {
                    self.stop_self("the engine was asked to stop elsewhere")
                }
                Mode::Client if CLIENT_EXIT.load(std::sync::atomic::Ordering::Relaxed) => {
                    self.exit_app("the engine is gone")
                }
                _ => {}
            }
        }

        /// The client's status refresh: re-discover the endpoint and move
        /// `打开设置` with it. Only transitions are logged, so an idling menu bar
        /// stays quiet.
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
                eprintln!("tray: engine discovery changed");
                *url = found.clone();
            }
            if let Some(open) = self.ivars().open_item.borrow().as_deref() {
                open.setEnabled(found.is_some());
            }
        }
    }

    unsafe impl NSObjectProtocol for TrayActions {}
);

struct TrayIvars {
    /// Which lifetime this item owns: its own engine, or a child.
    mode: Mode,
    /// `http://127.0.0.1:<port>/#t=<token>`, or `None` when no live engine is
    /// published. Read on the main thread only.
    panel_url: RefCell<Option<String>>,
    /// Kept so the status poll can enable/disable `打开设置`.
    open_item: RefCell<Option<Retained<NSMenuItem>>>,
    /// The strong self-reference the menu needs (it holds its target weakly).
    /// Set by [`run_inner`]; the cycle back is deliberate, the item lives as
    /// long as the process.
    target: RefCell<Option<Retained<AnyObject>>>,
    /// The main-thread proof from `run`: menu actions are dispatched there.
    mtm: MainThreadMarker,
}

impl TrayActions {
    fn new(mtm: MainThreadMarker, mode: Mode, panel_url: Option<String>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(TrayIvars {
            mode,
            panel_url: RefCell::new(panel_url),
            open_item: RefCell::new(None),
            target: RefCell::new(None),
            mtm,
        });
        // NSObject's `init`, which touches none of our ivars: writing them
        // first and initializing second is the whole handshake.
        unsafe { msg_send![super(this), init] }
    }

    /// Engine mode's `退出`: set the engine's own quit flag, stop the run loop,
    /// and wake it up so it notices. `stop:` only lands when the run loop comes
    /// around again, and an idle item has no other event to bring it around.
    fn stop_self(&self, why: &str) {
        if QUIT_HANDLED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        eprintln!("tray: {why} — stopping the engine");
        // SAFETY: an atomic store from the main thread; the same flag
        // `/api/quit` and the signal handler set.
        crate::request_quit();
        self.exit_app("the engine is stopping");
    }

    /// Client mode's `退出`: the engine is a child process, and it is stopped in
    /// the order [`crate::APP_QUIT_ORDER`] pins — stop, confirm gone, then
    /// close. The stopping itself runs on another thread because the bounded
    /// wait is measured in seconds and a frozen menu bar mid-quit looks like a
    /// hang; the poll timer closes the item when the thread is done.
    fn stop_child_then_exit(&self, why: &str) {
        if QUIT_HANDLED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        eprintln!("tray: {why} — stopping the engine before closing");
        std::thread::spawn(|| {
            for step in crate::APP_QUIT_ORDER {
                match step {
                    // One bounded call performs both: it posts the stop and
                    // then waits for the port and the pid to go.
                    crate::QuitStep::StopEngine | crate::QuitStep::WaitGone => {
                        if let Err(e) = crate::stop_engine_now() {
                            eprintln!("tray: the engine did not stop cleanly: {e}");
                        }
                    }
                    crate::QuitStep::ExitApp => {
                        CLIENT_EXIT.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        });
    }

    /// Stops the run loop: one empty application-defined event because an idle
    /// menu-bar item has nothing else to wake it.
    fn exit_app(&self, why: &str) {
        eprintln!("tray: {why} — closing the menu-bar item");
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
/// with no symbol catalog, which is why the caller falls back to a text title.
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

/// The word a menu-bar slot shows when the system has no symbol for it. A slot
/// the user cannot find — because the glyph is missing, or the bar is crowded
/// and an icon-only item vanishes — is worse than a word.
fn fallback_title(has_symbol: bool) -> Option<&'static str> {
    (!has_symbol).then_some("SmartVPN")
}

/// The status item's glyph and the word that stands in for it, decided once.
fn status_item_content() -> (Option<Retained<NSImage>>, Option<&'static str>) {
    let image = tray_image();
    let title = fallback_title(image.is_some());
    (image, title)
}

/// Ask for the one authorization, then wait (bounded) for the engine to
/// publish. On its own thread on purpose: the authorization dialog belongs to
/// `osascript`, and a run loop blocked until it is answered would freeze the
/// menu-bar item mid-dialog.
///
/// A dismissed dialog, a failed command, or an engine that never publishes all
/// end the same way: nothing is running, nothing is owned, and the item closes
/// itself. That is the whole "no half state" rule.
fn start_engine_and_watch() {
    // Whatever published before the dialog is not this launch's: a duplicate
    // double-click must not be able to stop the engine the first one started.
    let before = crate::published_engine_pid();
    let Some(endpoint) = crate::app_endpoint() else {
        eprintln!("tray: no machine-wide endpoint to publish; not asking for root");
        CLIENT_EXIT.store(true, std::sync::atomic::Ordering::Relaxed);
        return;
    };
    // The app's own pid, so a killed app takes its engine with it.
    let args = crate::engine_args(&endpoint, std::process::id());
    eprintln!("tray: asking for the one authorization");
    let answer = crate::platform_mac::start_engine_elevated(&args).map_err(|e| {
        eprintln!("tray: the authorized start failed: {e}");
    });
    match crate::after_ask(answer.map_err(|_| ())) {
        crate::AfterAsk::WatchEngine => {}
        crate::AfterAsk::ExitQuietly => {
            eprintln!("tray: authorization declined — nothing was started");
            close_with_nothing_left("declined", before);
            return;
        }
        crate::AfterAsk::ExitWithError => {
            close_with_nothing_left("the authorized start failed", before);
            return;
        }
    }
    let deadline = Instant::now() + ENGINE_WAIT;
    while Instant::now() < deadline {
        if crate::discover_panel_url().is_some() {
            eprintln!("tray: engine found — 打开设置 is enabled");
            return;
        }
        std::thread::sleep(ENGINE_POLL);
    }
    eprintln!(
        "tray: the engine published nothing within {}s — closing the item",
        ENGINE_WAIT.as_secs()
    );
    close_with_nothing_left("the engine never published", before);
}

/// The item is about to close without an engine to own. Nothing should be
/// running, but a start that failed after taking root is still a capture, so an
/// engine that was not there before the dialog is stopped through the verified
/// stop path first — a no-op when there is nothing new — and only then does the
/// app exit.
fn close_with_nothing_left(why: &str, before: Option<u32>) {
    let now = crate::published_engine_pid();
    if crate::stop_own_engine(before, now) {
        if let Err(e) = crate::stop_engine_now() {
            eprintln!("tray: {why}: a leftover engine did not stop cleanly: {e}");
        }
    }
    CLIENT_EXIT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Add one item with our own target and selector; automatic enabling would only
/// re-check what the poll already set.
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

/// `serve --tray`: the engine's own menu-bar item. The panel URL belongs to
/// this process, so there is nothing to discover and nothing to wait for.
pub fn run(panel_url: String) {
    run_inner(Mode::Engine, Some(panel_url));
}

/// The user launch: the GUI is this process and the engine is the elevated
/// child. `found` is an engine already publishing (attach, start nothing);
/// `None` means the one authorization is what starts it.
pub fn run_client(found: Option<String>) {
    run_inner(Mode::Client, found);
}

/// Build the item, its menu and its timers, then hand the thread to AppKit.
fn run_inner(mode: Mode, panel_url: Option<String>) {
    let mtm = MainThreadMarker::new().expect(
        "the menu-bar item must start on the main thread: NSStatusItem and \
         NSApplication are main-thread objects, and AppKit refuses them elsewhere",
    );
    let app = NSApplication::sharedApplication(mtm);
    // Accessory: menu-bar only. No Dock tile, no window, no main menu. The
    // bundle's `LSUIElement` says the same thing before this process exists.
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let start = if mode == Mode::Client {
        decide_client_start(panel_url.is_some())
    } else {
        ClientStart::Attach
    };

    let bar = NSStatusBar::systemStatusBar();
    let item = bar.statusItemWithLength(NSVariableStatusItemLength);
    if let Some(button) = item.button(mtm) {
        let (image, title) = status_item_content();
        button.setImage(image.as_deref());
        if let Some(title) = title {
            button.setTitle(&NSString::from_str(title));
        }
    }

    let actions = TrayActions::new(mtm, mode, panel_url);
    // The menu keeps its target weakly, so this strong reference is what keeps
    // the actions alive; `app.run()` below does not return until the item is
    // finished, so it lives as long as the item does.
    let target: Retained<AnyObject> = actions.clone().into_super().into_super();
    *actions.ivars().target.borrow_mut() = Some(target.clone());

    let menu = NSMenu::new(mtm);
    menu.setTitle(&NSString::from_str("SmartVPN"));
    menu.setAutoenablesItems(false);
    unsafe {
        let [open_title, quit_title] = menu_titles();
        let open = add_item(&menu, &target, open_title, sel!(openSettings:));
        let _quit = add_item(&menu, &target, quit_title, sel!(quitEngine:));
        // A panel link is only worth offering where there is a token behind it.
        open.setEnabled(actions.ivars().panel_url.borrow().is_some());
        *actions.ivars().open_item.borrow_mut() = Some(open);
        // The 0.25 s poll: a stop asked for by `/api/quit` or a signal still
        // has to reach the run loop from the main thread, and a finished child
        // stop has to close the item.
        let _poll = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
            POLL_SECONDS,
            &target,
            sel!(pollQuit:),
            None,
            true,
        );
        // A foreign engine can disappear at any time; this keeps the panel link
        // honest. Only the client item has anything to refresh.
        let _status = (mode == Mode::Client).then(|| {
            NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                STATUS_POLL_SECONDS,
                &target,
                sel!(pollStatus:),
                None,
                true,
            )
        });
    }
    // A menu on the item rather than a button action: a click opens it, and a
    // right-click does too, which is what the Windows tray does.
    item.setMenu(Some(&menu));

    // The item is on screen now, so the authorization dialog that follows lands
    // on a visible app. The panel page opens only when the user asks for it.
    if start == ClientStart::Ask {
        std::thread::spawn(start_engine_and_watch);
    }

    app.run();
    // `退出` stops this loop. Engine mode leaves the teardown to `serve`; client
    // mode has already stopped the child before it closes.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_is_exactly_open_and_quit_in_that_order() {
        assert_eq!(menu_titles(), ["打开设置", "退出"]);
    }

    /// Nothing in this build starts, installs, supervises or watches another
    /// process from a menu row: the launch does that, once, on its own. The list
    /// is the whole surface, so the wording that ships is the wording pinned.
    #[test]
    fn no_menu_row_starts_or_watches_an_engine() {
        for title in menu_titles() {
            assert!(!title.contains("启动"), "{title}");
            assert!(!title.contains("安装"), "{title}");
            assert!(!title.contains("引擎"), "{title}");
            assert!(!title.contains("重试"), "{title}");
        }
    }

    /// A menu-bar slot the user cannot find is worse than a word: the symbol can
    /// be absent (no symbol catalog, or a symbol this system does not have), and
    /// then the title is the only thing that keeps the app visible.
    #[test]
    fn the_item_falls_back_to_a_word_when_there_is_no_symbol() {
        assert_eq!(fallback_title(true), None, "a glyph needs no word");
        assert_eq!(fallback_title(false), Some("SmartVPN"));
    }

    /// An engine that already answers is attached to, never duplicated: a
    /// second one would fight over the utun and the engine lock.
    #[test]
    fn a_launch_with_a_live_engine_attaches_instead_of_asking() {
        assert_eq!(decide_client_start(true), ClientStart::Attach);
        assert_eq!(decide_client_start(false), ClientStart::Ask);
    }
}
