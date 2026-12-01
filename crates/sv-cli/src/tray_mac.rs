//! The macOS menu-bar item: the release row, a status row, `打开设置`, `重试启动`,
//! the engine log's path and `退出`.
//!
//! Two shapes, one implementation:
//!
//! * `serve --tray` — this process is the engine as well (a root or setuid
//!   launch). The status row says the engine is running; `退出` sets the
//!   engine's own quit flag and `serve` unwinds the routes, the managed hosts
//!   block and the engine lock.
//! * The app — this process is the menu bar. The engine is either one that
//!   already answers (attached) or the elevated child of the one authorization.
//!   Every row is painted from [`crate::app_state::Menu`]: nothing here decides,
//!   asks or waits on its own. The item closes only after the state machine says
//!   the engine's pid and control port are gone.
//!
//! The item used to own a second "ensure an engine" path of its own. That was
//! the second dialog, and the reason the item could disappear by itself.
//!
//! AppKit answers on the main thread only, so the authorization, the startup
//! watch and the endpoint poll run on other threads and report into the state
//! machine; a 0.25 s timer paints what they decided.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{class, define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventModifierFlags, NSEventType,
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusBarButton, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObjectProtocol, NSPoint, NSSize, NSString, NSTimer};

use crate::app_launch_mac as app;
use crate::app_state::{LaunchMode, Menu};

/// The SF Symbol the menu bar shows. A symbol is a line glyph, so
/// `setTemplate(true)` is honest: the bar paints it light or dark to match.
const TRAY_SYMBOL: &str = "network";

/// The glyph box in points. 18pt is what a current menu bar hands out, and a
/// vector symbol stays crisp at 2x.
const TRAY_POINTS: f64 = 18.0;

/// How often the item paints what another thread decided, and how often engine
/// mode checks the engine's quit flag. Short enough that a state change is never
/// something the user has to hunt for.
const POLL_SECONDS: f64 = 0.25;

/// One `退出` and one close: a second stop after the loop is already unwinding
/// would only repeat the log line and post a second event nobody reads.
static QUIT_HANDLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Which shape this item is. `Engine` owns the lifetime; `App` only paints and
/// forwards.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Engine,
    App,
}

/// The six rows, in the order they are added to the menu.
struct MenuItems {
    /// First, so the one row the user can act on is at the top; hidden until
    /// the release checker answers. [`TrayActions::paint_notice`] paints it from
    /// [`crate::update_notice`], never from the launch state machine, so it is
    /// not in [`MenuItems::pairs`].
    update: Retained<NSMenuItem>,
    status: Retained<NSMenuItem>,
    open: Retained<NSMenuItem>,
    retry: Retained<NSMenuItem>,
    log: Retained<NSMenuItem>,
    quit: Retained<NSMenuItem>,
}

impl MenuItems {
    /// The five rows the state machine fills, and the state they paint, zipped
    /// once so no build can add a row that the state machine does not fill. The
    /// release row is not here: the checker, not the launch state, owns it.
    fn pairs<'a>(&'a self, menu: &'a Menu) -> [(&'a NSMenuItem, &'a crate::app_state::Row); 5] {
        [
            (&self.status, &menu.status),
            (&self.open, &menu.open),
            (&self.retry, &menu.retry),
            (&self.log, &menu.log),
            (&self.quit, &menu.quit),
        ]
    }
}

struct TrayIvars {
    mode: Mode,
    /// Set right after construction: the menu items need the action target,
    /// which is this object, so they cannot exist before it does.
    items: RefCell<Option<MenuItems>>,
    /// The rows as last painted. Painting only on change keeps an idle menu bar
    /// from rewriting five titles four times a second.
    painted: RefCell<Option<Menu>>,
    /// The release tag the marker is showing, so the item is touched only when
    /// the answer changes.
    notice: RefCell<Option<String>>,
    /// The status button and the word it shows without a marker, so the marker
    /// can be added and taken away without losing a fallback title.
    button: RefCell<Option<Retained<NSStatusBarButton>>>,
    base_title: RefCell<String>,
    /// The strong self-reference the menu needs (it holds its target weakly).
    target: RefCell<Option<Retained<AnyObject>>>,
    /// The main-thread proof from `run_inner`: menu actions arrive there.
    mtm: MainThreadMarker,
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
            let state = app::snapshot();
            let Some(url) = state.url() else {
                eprintln!("tray: no live panel to open");
                return;
            };
            let shown = url.split('#').next().unwrap_or(url);
            eprintln!("tray: 打开设置 -> {shown}");
            open_in_browser(url);
        }

        /// `发现新版本`: the browser opens the download page. Nothing is
        /// installed from here - macOS replaces the bundle by hand.
        #[unsafe(method(openDownload:))]
        fn open_download(&self, _sender: Option<&AnyObject>) {
            eprintln!("tray: 有更新 -> {}", crate::update_notice::DOWNLOAD_URL);
            open_in_browser(crate::update_notice::DOWNLOAD_URL);
        }

        /// `重试启动`: the user's own next attempt. The controller raises at
        /// most one authorization for it, and only if no engine answers.
        #[unsafe(method(retryStart:))]
        fn retry_start(&self, _sender: Option<&AnyObject>) {
            if self.ivars().mode != Mode::App {
                return;
            }
            eprintln!("tray: 重试启动");
            app::retry();
        }

        /// `退出`: the one way out. Engine mode stops its own run loop; app mode
        /// hands the stop to the controller and lets the timer close the item
        /// once the engine is really gone.
        #[unsafe(method(quitApp:))]
        fn quit_app(&self, _sender: Option<&AnyObject>) {
            match self.ivars().mode {
                Mode::Engine => self.stop_self("退出"),
                Mode::App => {
                    eprintln!("tray: 退出 — stopping the engine before closing");
                    app::quit();
                }
            }
        }

        /// The one timer: paint the decision, and act on the two facts that
        /// end the item — the engine's quit flag in engine mode, a finished
        /// verified stop in app mode.
        #[unsafe(method(pollState:))]
        fn poll_state(&self, _sender: Option<&AnyObject>) {
            match self.ivars().mode {
                Mode::Engine if crate::quit_requested() => {
                    self.stop_self("the engine was asked to stop elsewhere")
                }
                Mode::App => {
                    let state = app::snapshot();
                    self.paint(&state.menu());
                    self.paint_notice();
                    if state.is_finished()
                        && !QUIT_HANDLED.swap(true, std::sync::atomic::Ordering::Relaxed)
                    {
                        self.exit_app("the engine is gone");
                    }
                }
                Mode::Engine => {}
            }
        }
    }

    unsafe impl NSObjectProtocol for TrayActions {}
);

impl TrayActions {
    fn new(mtm: MainThreadMarker, mode: Mode) -> Retained<Self> {
        let this = Self::alloc().set_ivars(TrayIvars {
            mode,
            items: RefCell::new(None),
            painted: RefCell::new(None),
            notice: RefCell::new(None),
            button: RefCell::new(None),
            base_title: RefCell::new(String::new()),
            target: RefCell::new(None),
            mtm,
        });
        // NSObject's `init`, which touches none of our ivars: writing them
        // first and initializing second is the whole handshake.
        unsafe { msg_send![super(this), init] }
    }

    /// Paint the rows this state names. Only on change: an idle menu bar is not
    /// a redraw loop.
    fn paint(&self, menu: &Menu) {
        let items = self.ivars().items.borrow();
        let Some(items) = items.as_ref() else {
            return;
        };
        let mut painted = self.ivars().painted.borrow_mut();
        if painted.as_ref() == Some(menu) {
            return;
        }
        for (item, row) in items.pairs(menu) {
            item.setTitle(&NSString::from_str(&row.title));
            item.setEnabled(row.enabled);
            item.setHidden(row.hidden);
        }
        *painted = Some(menu.clone());
    }

    /// Show or withdraw the release row and the marker on the glyph. The
    /// checker is the only writer of the tag, so a `None` here also withdraws a
    /// marker that was shown before.
    fn paint_notice(&self) {
        let tag = crate::update_notice::available();
        {
            let mut painted = self.ivars().notice.borrow_mut();
            if *painted == tag {
                return;
            }
            *painted = tag.clone();
        }
        if let Some(items) = self.ivars().items.borrow().as_ref() {
            match &tag {
                Some(tag) => {
                    items
                        .update
                        .setTitle(&NSString::from_str(&crate::update_notice::row_title(tag)));
                    items.update.setHidden(false);
                }
                None => items.update.setHidden(true),
            }
        }
        if let Some(button) = self.ivars().button.borrow().as_ref() {
            let base = self.ivars().base_title.borrow().clone();
            button.setTitle(&NSString::from_str(&marker_title(&base, tag.is_some())));
        }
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

/// Hand the panel's URL to the session's default browser.
///
/// The URL carries the control token in its fragment, and the token is the whole
/// capability over this machine's engine, so it must never travel in an argument
/// vector: `/usr/bin/open <url>` is readable by every local user in `ps` for as
/// long as the child runs, and the panel needs the fragment — the page reads it
/// from the address and there is no other way in. `NSWorkspace` takes the URL
/// inside this process, which is the only shape that opens the browser and keeps
/// the token off every other process's command line.
fn open_in_browser(url: &str) {
    let text = NSString::from_str(url);
    // SAFETY: `URLWithString:` is a Foundation class method that answers an
    // autoreleased `NSURL` or nil. The pointer is dereferenced only inside this
    // function, where the surrounding autorelease pool still holds the object.
    let nsurl: *mut AnyObject = unsafe { msg_send![class!(NSURL), URLWithString: &*text] };
    if nsurl.is_null() {
        eprintln!("tray: 打开设置: the panel address is not a location");
        return;
    }
    // SAFETY: `+sharedWorkspace` answers the process's own NSWorkspace singleton.
    let workspace: *mut AnyObject = unsafe { msg_send![class!(NSWorkspace), sharedWorkspace] };
    if workspace.is_null() {
        eprintln!("tray: 打开设置: this session has no workspace to hand the panel to");
        return;
    }
    // SAFETY: `openURL:` takes one `NSURL` and answers `YES`/`NO`; both pointers
    // were checked non-null above, and the message is sent on the main thread,
    // which is where a menu action arrives (see `TrayIvars::mtm`).
    let opened: bool = unsafe { msg_send![&*workspace, openURL: &*nsurl] };
    if !opened {
        // Said, not retried through `argv`: the fallback would be the leak this
        // function exists to avoid.
        eprintln!("tray: 打开设置: the default browser refused the panel address");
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

/// The word a menu-bar slot shows, with or without the update marker. A dot
/// beside the word is the whole "an update is waiting" signal in the bar; the
/// release row says what it is. With a symbol there is no word, so the marker is
/// the dot alone; with neither the symbol nor an update the slot says nothing.
fn marker_title(base: &str, has_update: bool) -> String {
    if has_update {
        format!("{base}•")
    } else {
        base.to_string()
    }
}

/// Add one sentence-only row: no action, no target, nothing to click. The two
/// rows that say what is happening are labels, not controls.
unsafe fn add_label(menu: &NSMenu) -> Retained<NSMenuItem> {
    menu.addItemWithTitle_action_keyEquivalent(&NSString::new(), None, &NSString::new())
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
    app::engine_running(panel_url);
    run_inner(Mode::Engine, None);
}

/// The user launch. `mode` is what the launch decided before the item existed;
/// the controller attaches or asks, and the item paints it.
pub fn run_app(mode: LaunchMode) {
    run_inner(Mode::App, Some(mode));
}

/// Build the item, its menu and its timer, then hand the thread to AppKit.
fn run_inner(mode: Mode, start: Option<LaunchMode>) {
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
    let mut status_button: Option<Retained<NSStatusBarButton>> = None;
    let mut base_title = String::new();
    if let Some(button) = item.button(mtm) {
        let (image, title) = status_item_content();
        button.setImage(image.as_deref());
        if let Some(title) = title {
            button.setTitle(&NSString::from_str(title));
            base_title = title.to_string();
        }
        status_button = Some(button);
    }

    let actions = TrayActions::new(mtm, mode);
    *actions.ivars().button.borrow_mut() = status_button;
    *actions.ivars().base_title.borrow_mut() = base_title;
    // One read-only check for the whole process: the menu bar paints whatever it
    // reports. Nothing is downloaded or installed from here.
    //
    // The app shape only: engine mode's poll never calls `paint_notice`, so its
    // item cannot show the row or the marker, and asking it to poll GitHub for
    // an answer nothing paints would be a network call for a menu that can never
    // change. A root/`serve --tray` launch follows releases through the
    // updater's own path, not through this marker.
    if mode == Mode::App {
        crate::update_notice::start();
    }
    // The menu keeps its target weakly, so this strong reference is what keeps
    // the actions alive; `app.run()` below does not return until the item is
    // finished, so it lives as long as the item does.
    let target: Retained<AnyObject> = actions.clone().into_super().into_super();
    *actions.ivars().target.borrow_mut() = Some(target.clone());

    let menu = NSMenu::new(mtm);
    menu.setTitle(&NSString::from_str("SmartVPN"));
    menu.setAutoenablesItems(false);
    let items = unsafe {
        // Added first so the release row sits at the top of the menu; the order
        // `MenuItems` declares its fields in is this add order.
        let update = add_item(&menu, &target, "", sel!(openDownload:));
        update.setHidden(true);
        MenuItems {
            update,
            status: add_label(&menu),
            open: add_item(&menu, &target, crate::app_state::OPEN_TITLE, sel!(openSettings:)),
            retry: add_item(&menu, &target, crate::app_state::RETRY_TITLE, sel!(retryStart:)),
            log: add_label(&menu),
            quit: add_item(&menu, &target, crate::app_state::QUIT_TITLE, sel!(quitApp:)),
        }
    };
    *actions.ivars().items.borrow_mut() = Some(items);
    unsafe {
        // The 0.25 s poll: it paints what the controller decided and closes the
        // item when the verified stop finished. Nothing else changes the item.
        let _poll = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
            POLL_SECONDS,
            &target,
            sel!(pollState:),
            None,
            true,
        );
    }
    // A menu on the item rather than a button action: a click opens it, and a
    // right-click does too, which is what the Windows tray does.
    item.setMenu(Some(&menu));

    // The item is on screen from here on, in every state: before the dialog,
    // while the engine comes up, after a failure, and after a refusal. Nothing
    // below can close it except `退出`.
    actions.paint(&app::snapshot().menu());
    if let Some(mode) = start {
        app::begin(mode);
        // The launch decides `Asking` synchronously, so the row names what the
        // user is about to be asked for before the dialog exists.
        actions.paint(&app::snapshot().menu());
    }

    app.run();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_state::{self, App, Event, Phase};

    /// A menu-bar slot the user cannot find is worse than a word: the symbol can
    /// be absent (no symbol catalog, or a symbol this system does not have), and
    /// then the title is the only thing that keeps the app visible.
    #[test]
    fn the_item_falls_back_to_a_word_when_there_is_no_symbol() {
        assert_eq!(fallback_title(true), None, "a glyph needs no word");
        assert_eq!(fallback_title(false), Some("SmartVPN"));
    }

    /// The marker is a dot on the word or on nothing: it comes and goes with the
    /// release checker, and takes the fallback word with it when there is none.
    #[test]
    fn the_marker_is_a_dot_on_the_word_or_the_dot_alone() {
        assert_eq!(marker_title("SmartVPN", true), "SmartVPN•");
        assert_eq!(marker_title("SmartVPN", false), "SmartVPN");
        assert_eq!(marker_title("", true), "•", "a symbol slot shows the dot");
        assert_eq!(marker_title("", false), "", "no word, no update: nothing");
    }

    /// The item is never a dead end: `退出` is always there, a start is on offer
    /// when nothing runs, and `打开设置` exists only once there is a panel.
    #[test]
    fn the_item_is_never_a_dead_end() {
        let menu = App::new().menu();
        assert_eq!(menu.status.title, app_state::IDLE_TITLE);
        assert!(menu.quit.enabled && !menu.quit.hidden);
        assert!(menu.open.hidden, "nothing to open before an engine answers");
        assert!(menu.retry.enabled && !menu.retry.hidden);
        assert!(menu.log.hidden);
    }

    /// The rows a failure shows are the five the state machine names, painted
    /// in one pass: a status sentence, no greyed-out settings, a retry, and the
    /// log the reason came from.
    #[test]
    fn a_failure_paints_one_sentence_a_retry_and_the_log() {
        let mut state = App::new();
        state.apply(Event::Launch);
        state.apply(Event::Authorized);
        state.apply(Event::StartupFailed {
            line: "relay-mac: utun0: Operation not permitted".into(),
        });
        assert_eq!(state.phase(), Phase::Failed);
        let menu = state.menu();
        assert!(menu.status.title.contains("Operation not permitted"));
        assert!(menu.retry.enabled && !menu.retry.hidden);
        assert_eq!(menu.retry.title, app_state::RETRY_TITLE);
        assert!(menu.log.title.contains(sv_model::paths::engine_log()));
        assert!(menu.open.hidden);
        assert_eq!(menu.quit.title, app_state::QUIT_TITLE);
    }

    /// Attached to a live engine: settings work, and there is nothing to retry.
    #[test]
    fn an_attached_item_offers_settings_and_quit_only() {
        let state = App::attached(Some("http://127.0.0.1:4000/#t=t0k".into()));
        let menu = state.menu();
        assert_eq!(menu.status.title, app_state::UP_TITLE);
        assert!(menu.open.enabled && !menu.open.hidden);
        assert!(menu.retry.hidden);
        assert!(menu.log.hidden);
        assert!(menu.quit.enabled);
    }
}
