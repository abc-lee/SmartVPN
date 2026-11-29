//! The macOS app's launch, as data.
//!
//! The launch used to be glue spread over three owners: a decision in `main`,
//! an ask in `platform_mac`, and a second "ensure" path inside the menu-bar
//! item that asked again when nothing had published. That is how one
//! double-click could raise two dialogs, wait half a minute with nothing on
//! screen to say why, show a greyed-out `打开设置`, and then quit by itself.
//!
//! This module is the whole decision surface, and it is pure: one state per
//! truth, one event shape per fact, and the actions a state demands. Everything
//! that touches AppKit, `osascript`, the endpoint file or a log lives in
//! [`crate::app_launch_mac`] and only *reports* here; nothing there decides.
//!
//! The four things a human cannot check without a password dialog and a menu
//! bar are pinned by the tests below: every state, every transition, the
//! single-ask invariant, and the quit order.

use crate::platform_mac::Privilege;

/// Where the elevated engine writes its output. The launch line redirects
/// stdout and stderr here, and the menu names this path when a start fails, so
/// a failure is never only a blank status row.
pub const ENGINE_LOG: &str = "/var/log/smartvpn-engine.log";

/// One log line is all a menu row has room for. Past this the line is cut with
/// an ellipsis instead of pushing `退出` off the screen.
const DETAIL_CHARS: usize = 120;

/// Two consecutive misses before a running engine is called gone. One 300 ms
/// connect timeout is a busy machine, not a dead engine.
const MISSES_BEFORE_GONE: u8 = 2;

/// The row wording. Constants because the tests pin the words the human has to
/// accept, and because two modules must not invent two spellings.
pub const IDLE_TITLE: &str = "未启动";
pub const DISMISSED_DETAIL: &str = "未启动：已取消管理员授权";
pub const ASKING_TITLE: &str = "正在请求管理员授权…";
pub const STARTING_TITLE: &str = "正在启动引擎…";
pub const UP_TITLE: &str = "引擎运行中";
/// `Phase::Up` with the engine's own reason that it is not capturing.
pub const UP_NO_CAPTURE: &str = "引擎运行中，未接管流量：";
pub const UP_NO_TOKEN_TITLE: &str = "引擎运行中（没有可用的控制令牌）";
pub const GONE_DETAIL: &str = "引擎已退出：控制端口不再响应";
pub const STOPPING_TITLE: &str = "正在停止引擎…";
pub const EXITING_TITLE: &str = "正在退出…";
pub const OPEN_TITLE: &str = "打开设置";
pub const RETRY_TITLE: &str = "重试启动";
pub const QUIT_TITLE: &str = "退出";

/// The three starts a double-click can be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LaunchMode {
    /// Already privileged (`sudo`, or a setuid install): this process is the
    /// app and the engine both. One process, no dialog.
    InProcess,
    /// An engine answers already: attach to it. Nothing is started and nothing
    /// is asked, so a second double-click cannot take the first one's engine.
    Attach,
    /// Nothing answers and this process is not privileged: one authorization.
    Ask,
}

/// What a launch does, from the two facts known before anything is asked.
///
/// Privilege wins over a live engine: a setuid or root start is the engine in
/// this process, and asking a dialog for a start that needs no root is the
/// double prompt the rewrite exists to remove.
pub fn decide(privilege: Privilege, engine_live: bool) -> LaunchMode {
    match privilege {
        Privilege::Root | Privilege::Setuid => LaunchMode::InProcess,
        Privilege::Unprivileged if engine_live => LaunchMode::Attach,
        Privilege::Unprivileged => LaunchMode::Ask,
    }
}

/// One truth about the app at a time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Nothing was started and nothing answers: the item says 未启动.
    Idle,
    /// The one admin dialog is up. This is the only thing a user waits on.
    Asking,
    /// Authorized: the elevated child is coming up and the item says so.
    Starting,
    /// An engine answers. `打开设置` is live from here on.
    Up,
    /// The attempt ended without an engine. The item stays, with the reason.
    Failed,
    /// `退出`: the verified stop is running. The app may not close yet.
    Stopping,
    /// The stop finished. The item may close now.
    Exiting,
}

/// What a state demands of the process that owns it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// Raise the one authorization and start the engine under it.
    Ask,
    /// Stop the engine through the verified stop path and wait for its pid and
    /// its control port to be gone.
    StopEngine,
    /// Close the menu-bar item and let the process end.
    Exit,
}

/// One fact the controller reports.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// The app started with nothing to attach to.
    Launch,
    /// The user picked `重试启动`.
    Retry,
    /// The one dialog was answered with a password.
    Authorized,
    /// The dialog was dismissed. Nothing was started.
    Dismissed,
    /// The authorized command itself failed, before any engine existed.
    AskFailed { line: String },
    /// A poll found a live engine. `url` is `None` for an engine that published
    /// no control token (there is one to talk to, none to open a panel with);
    /// `gap` is the engine's own one-line reason that it is up but not
    /// capturing, and `None` when its data path is running.
    EngineUp {
        url: Option<String>,
        gap: Option<String>,
    },
    /// A poll found no live engine.
    ProbeMiss,
    /// The engine's own log named a reason the process is ending.
    StartupFailed { line: String },
    /// The startup budget ran out with no engine to attach to.
    StartupTimeout { line: String },
    /// The user picked `退出`.
    Quit,
    /// The verified stop finished: pid gone, control port closed.
    Stopped,
    /// The stop did not finish. The app stays up and says so.
    StopFailed { line: String },
}

/// One menu row: what it says, whether it can be clicked, whether it is there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Row {
    pub title: String,
    pub enabled: bool,
    pub hidden: bool,
}

impl Row {
    fn shown(title: impl Into<String>, enabled: bool) -> Self {
        Self {
            title: title.into(),
            enabled,
            hidden: false,
        }
    }

    fn hidden(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            enabled: false,
            hidden: true,
        }
    }
}

/// The rows the menu-bar item paints. The item holds them in this order, and
/// only this struct decides what they say.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Menu {
    /// A sentence, never blank: what is happening, or what failed and why.
    pub status: Row,
    /// Enabled exactly when an engine answers with a usable panel address.
    pub open: Row,
    /// Present exactly when a start can be tried again.
    pub retry: Row,
    /// Present exactly when something failed, and it names the engine's log.
    pub log: Row,
    /// Always there: exiting is the user's choice, and the only way out.
    pub quit: Row,
}

/// The app as one value: the phase, the facts behind it, and how many
/// authorizations it has ever raised.
#[derive(Clone, Debug)]
pub struct App {
    phase: Phase,
    url: Option<String>,
    detail: Option<String>,
    /// The engine's own reason that it is up but not carrying traffic.
    gap: Option<String>,
    asks: u32,
    misses: u8,
}

impl App {
    /// Nothing started yet.
    pub const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            url: None,
            detail: None,
            gap: None,
            asks: 0,
            misses: 0,
        }
    }

    /// An engine answers already: attach, ask for nothing.
    pub fn attached(url: Option<String>) -> Self {
        Self {
            phase: Phase::Up,
            url,
            detail: None,
            gap: None,
            asks: 0,
            misses: 0,
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    /// Whether `重试启动` is offered: only when nothing is in flight and no
    /// engine answers.
    pub fn retry_allowed(&self) -> bool {
        matches!(self.phase, Phase::Idle | Phase::Failed)
    }

    /// Whether the item may close: only after the verified stop finished.
    pub fn is_finished(&self) -> bool {
        self.phase == Phase::Exiting
    }

    /// Apply one fact and answer what the process must do about it.
    pub fn apply(&mut self, event: Event) -> Vec<Action> {
        match event {
            // The launch and the user's own retry are the only two facts that
            // may ever raise a dialog, and each raises it at most once: a phase
            // that is not Idle/Failed ignores both, so a second request for the
            // start already in flight cannot ask again.
            Event::Launch | Event::Retry => self.begin_attempt(),

            Event::Authorized => {
                if self.phase == Phase::Asking {
                    self.phase = Phase::Starting;
                    self.detail = None;
                }
                Vec::new()
            }

            Event::Dismissed => {
                if self.phase == Phase::Asking {
                    self.phase = Phase::Idle;
                    self.url = None;
                    self.detail = Some(DISMISSED_DETAIL.to_string());
                    self.misses = 0;
                }
                Vec::new()
            }

            Event::AskFailed { line } => {
                if matches!(self.phase, Phase::Asking | Phase::Starting) {
                    self.fail_start(line);
                }
                Vec::new()
            }

            Event::EngineUp { url, gap } => {
                // A start that races the quit is the stop path's business: it
                // is about to be stopped, so it must not make the item look
                // healthy for a moment first.
                if !matches!(self.phase, Phase::Stopping | Phase::Exiting) {
                    self.phase = Phase::Up;
                    self.url = url;
                    self.detail = None;
                    self.gap = gap;
                    self.misses = 0;
                }
                Vec::new()
            }

            Event::ProbeMiss => {
                if self.phase == Phase::Up {
                    self.misses = self.misses.saturating_add(1);
                    if self.misses >= MISSES_BEFORE_GONE {
                        self.phase = Phase::Failed;
                        self.url = None;
                        self.gap = None;
                        self.detail = Some(GONE_DETAIL.to_string());
                    }
                }
                Vec::new()
            }

            Event::StartupFailed { line } | Event::StartupTimeout { line } => {
                if matches!(self.phase, Phase::Asking | Phase::Starting) {
                    self.fail_start(line);
                }
                Vec::new()
            }

            Event::StopFailed { line } => {
                if self.phase == Phase::Stopping {
                    self.phase = Phase::Failed;
                    self.url = None;
                    self.detail = Some(truncate(&format!("退出失败：{line}；引擎可能仍在运行")));
                }
                Vec::new()
            }

            // One quit path, whatever the state: every exit goes through the
            // verified stop, so even a quit with no engine proves there is
            // nothing left to stop before the item closes.
            Event::Quit => match self.phase {
                Phase::Exiting | Phase::Stopping => Vec::new(),
                _ => {
                    self.phase = Phase::Stopping;
                    vec![Action::StopEngine]
                }
            },

            Event::Stopped => {
                if self.phase == Phase::Stopping {
                    self.phase = Phase::Exiting;
                    self.url = None;
                    vec![Action::Exit]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn begin_attempt(&mut self) -> Vec<Action> {
        if !self.retry_allowed() {
            return Vec::new();
        }
        self.asks += 1;
        self.phase = Phase::Asking;
        self.url = None;
        self.detail = None;
        self.gap = None;
        self.misses = 0;
        vec![Action::Ask]
    }

    fn fail_start(&mut self, line: String) {
        self.phase = Phase::Failed;
        self.url = None;
        self.gap = None;
        self.misses = 0;
        self.detail = Some(truncate(&format!("启动失败：{line}")));
    }

    /// The status sentence. Always one line and never empty: a blank row next
    /// to a greyed-out `打开设置` was the whole complaint.
    fn status(&self) -> String {
        match self.phase {
            Phase::Idle => self.detail.clone().unwrap_or_else(|| IDLE_TITLE.to_string()),
            Phase::Asking => ASKING_TITLE.to_string(),
            Phase::Starting => STARTING_TITLE.to_string(),
            Phase::Up if self.gap.is_some() => {
                format!("{UP_NO_CAPTURE}{}", self.gap.as_deref().unwrap_or_default())
            }
            Phase::Up if self.url.is_some() => UP_TITLE.to_string(),
            Phase::Up => UP_NO_TOKEN_TITLE.to_string(),
            Phase::Failed => self
                .detail
                .clone()
                .unwrap_or_else(|| IDLE_TITLE.to_string()),
            Phase::Stopping => STOPPING_TITLE.to_string(),
            Phase::Exiting => EXITING_TITLE.to_string(),
        }
    }

    /// What the item paints for this state.
    pub fn menu(&self) -> Menu {
        let open = match self.url.as_deref() {
            Some(_) => Row::shown(OPEN_TITLE, true),
            None => Row::hidden(OPEN_TITLE),
        };
        let retry = if self.retry_allowed() {
            Row::shown(RETRY_TITLE, true)
        } else {
            Row::hidden(RETRY_TITLE)
        };
        let log_title = format!("日志：{ENGINE_LOG}");
        let log = if self.phase == Phase::Failed {
            Row::shown(log_title, false)
        } else {
            Row::hidden(log_title)
        };
        Menu {
            status: Row::shown(self.status(), false),
            open,
            retry,
            log,
            quit: Row::shown(QUIT_TITLE, true),
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

/// A byte range of the engine log, read as text: the part this attempt wrote,
/// from an offset taken before the authorization. Offsets are bytes because the
/// file is appended to by another process; a split character becomes a
/// replacement character and nothing else.
pub fn attempt_slice(log: &[u8], offset: u64) -> String {
    let start = (offset as usize).min(log.len());
    String::from_utf8_lossy(&log[start..]).into_owned()
}

/// The pid the launch line recorded for this attempt, once that line is there.
///
/// It is the only liveness fact available before the engine publishes its
/// endpoint, so it is what separates "still coming up" from "already gone".
pub fn attempt_pid(log: &str) -> Option<u32> {
    log.lines().find_map(|raw| {
        let rest = raw.trim().strip_prefix("== smartvpn engine pid=")?;
        rest.strip_suffix("==")?.trim().parse().ok()
    })
}

/// A line that can only mean the process is ending: a panic, a fatal abort, or
/// anyhow's own `Error: …` from `main`. Used to fail a start immediately
/// instead of sitting out the whole budget.
pub fn fatal_line(log: &str) -> Option<String> {
    log.lines().find_map(|raw| {
        let line = raw.trim();
        if line.is_empty() || is_our_marker(line) {
            return None;
        }
        let lower = line.to_ascii_lowercase();
        let fatal = lower.contains("panicked")
            || lower.starts_with("error: ")
            || lower.contains("fatal error")
            || lower.contains("abort");
        fatal.then(|| one_line(line))
    })
}

/// The line a failure is reported with: the first line that reads like a
/// failure, else the last line the log got, else `None` when this attempt wrote
/// nothing but our own marker.
///
/// First, because that is the line that started the trouble; the last line as
/// the fallback, because progress is more informative than nothing.
pub fn first_failing_line(log: &str) -> Option<String> {
    let mut last: Option<String> = None;
    for raw in log.lines() {
        let line = raw.trim();
        if line.is_empty() || is_our_marker(line) {
            continue;
        }
        if reads_as_failure(&line.to_ascii_lowercase()) {
            return Some(one_line(line));
        }
        last = Some(one_line(line));
    }
    last
}

/// The sentence a startup failure shows when the log has nothing to blame: the
/// log's own path, so the human knows where to look next.
pub fn startup_failure_line(log: &str) -> String {
    first_failing_line(log).unwrap_or_else(|| format!("{ENGINE_LOG} 是空的"))
}

fn reads_as_failure(lower: &str) -> bool {
    const MARKS: [&str; 12] = [
        "panic",
        "error",
        "fatal",
        "failed",
        "failure",
        "cannot",
        "unable",
        "refus",
        "denied",
        "not permitted",
        "no such file",
        "unavailable",
    ];
    MARKS.iter().any(|mark| lower.contains(mark))
}

fn is_our_marker(line: &str) -> bool {
    line.starts_with("== smartvpn ")
}

/// One line, whitespace collapsed: a menu row is a row, not a paragraph.
pub fn one_line(line: &str) -> String {
    let flat = line.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate(&flat)
}

fn truncate(text: &str) -> String {
    let mut out: String = text.chars().take(DETAIL_CHARS).collect();
    if text.chars().count() > DETAIL_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_in(phase: Phase) -> App {
        App {
            phase,
            url: if matches!(phase, Phase::Up) {
                Some("http://127.0.0.1:4000/#t=t0k".to_string())
            } else {
                None
            },
            detail: if matches!(phase, Phase::Failed) {
                Some("启动失败：tun: utun0: Operation not permitted".to_string())
            } else {
                None
            },
            gap: None,
            asks: 1,
            misses: 0,
        }
    }

    fn all_events() -> Vec<Event> {
        vec![
            Event::Launch,
            Event::Retry,
            Event::Authorized,
            Event::Dismissed,
            Event::AskFailed {
                line: "osascript: boom".into(),
            },
            Event::EngineUp { url: None, gap: None },
            Event::ProbeMiss,
            Event::StartupFailed {
                line: "panicked at src/main.rs".into(),
            },
            Event::StartupTimeout {
                line: "20 秒内没有发布控制端口".into(),
            },
            Event::Quit,
            Event::Stopped,
            Event::StopFailed {
                line: "did not stop".into(),
            },
        ]
    }

    /// A privileged start needs no dialog at all, and a live engine is attached
    /// to instead of duplicated: only "nothing answers and I am not root" asks.
    #[test]
    fn a_launch_runs_in_place_attaches_or_asks_once() {
        use Privilege::*;
        assert_eq!(decide(Root, false), LaunchMode::InProcess);
        assert_eq!(decide(Setuid, false), LaunchMode::InProcess);
        assert_eq!(decide(Root, true), LaunchMode::InProcess, "root keeps the engine in-process");
        assert_eq!(decide(Unprivileged, true), LaunchMode::Attach);
        assert_eq!(decide(Unprivileged, false), LaunchMode::Ask);
    }

    /// Requirement 1: one authorization, one owner, and the item says so while
    /// the dialog is up.
    #[test]
    fn a_launch_asks_exactly_once() {
        let mut app = App::new();
        assert_eq!(app.phase(), Phase::Idle);
        assert_eq!(app.apply(Event::Launch), vec![Action::Ask]);
        assert_eq!(app.phase(), Phase::Asking);
        assert_eq!(app.asks, 1);
        assert_eq!(app.menu().status.title, ASKING_TITLE);
    }

    /// A second launch request for the start already in flight is not a second
    /// authorization. This is the shape the tray's old "ensure" path had, and
    /// the reason a double-click could ask twice.
    #[test]
    fn a_second_launch_request_never_asks_again() {
        let mut app = App::new();
        assert_eq!(app.apply(Event::Launch), vec![Action::Ask]);
        for _ in 0..3 {
            assert_eq!(app.apply(Event::Launch), Vec::<Action>::new());
            assert_eq!(app.apply(Event::Retry), Vec::<Action>::new());
        }
        assert_eq!(app.asks, 1);
    }

    /// The invariant, stated over the whole surface: of every fact the process
    /// can report, only a launch or a retry may ask, and only from a state that
    /// has no attempt in flight.
    #[test]
    fn no_fact_but_a_launch_or_a_retry_can_raise_a_dialog() {
        let phases = [
            Phase::Idle,
            Phase::Asking,
            Phase::Starting,
            Phase::Up,
            Phase::Failed,
            Phase::Stopping,
            Phase::Exiting,
        ];
        for phase in phases {
            for event in all_events() {
                if matches!(event, Event::Launch | Event::Retry) {
                    continue;
                }
                let mut app = app_in(phase);
                let actions = app.apply(event.clone());
                assert!(
                    !actions.contains(&Action::Ask),
                    "{phase:?} + {event:?} asked a dialog"
                );
                assert_eq!(app.asks, 1, "{phase:?} + {event:?} changed the ask count");
            }
        }
    }

    /// A retry is the user's own next attempt, so it asks once — and only once,
    /// however many facts arrive while it runs.
    #[test]
    fn a_retry_asks_once_in_its_own_attempt() {
        let mut app = app_in(Phase::Failed);
        assert_eq!(app.apply(Event::Retry), vec![Action::Ask]);
        assert_eq!(app.asks, 2, "one launch, one retry: two attempts, two asks");
        for event in all_events() {
            if matches!(event, Event::Launch | Event::Retry) {
                continue;
            }
            app.apply(event);
            assert_eq!(app.asks, 2);
        }
    }

    /// The engine can answer while its capture is down — a refused utun, a
    /// boundary that walked in before the routes. The item says so with the
    /// engine's own line and still offers the panel, because the panel is where
    /// the detail lives.
    #[test]
    fn an_engine_without_capture_says_so_and_keeps_the_panel() {
        let mut app = App::new();
        app.apply(Event::Launch);
        app.apply(Event::Authorized);
        app.apply(Event::EngineUp {
            url: Some("http://127.0.0.1:4000/#t=t0k".into()),
            gap: Some("utun open failed: Operation not permitted".into()),
        });
        assert_eq!(app.phase(), Phase::Up);
        let menu = app.menu();
        assert_eq!(
            menu.status.title,
            "引擎运行中，未接管流量：utun open failed: Operation not permitted"
        );
        assert!(menu.open.enabled && !menu.open.hidden);
        assert!(menu.retry.hidden);
        // The gap is not a failure: the engine is there, so a retry would only
        // start a second one.
        assert!(menu.quit.enabled);
        // A poll that finds the capture back says so again, without the caveat.
        app.apply(Event::EngineUp {
            url: Some("http://127.0.0.1:4000/#t=t0k".into()),
            gap: None,
        });
        assert_eq!(app.menu().status.title, UP_TITLE);
    }

    /// Requirement 4: dismissing the dialog starts nothing, and the item stays
    /// up with a clear 未启动 state and the one start still on offer.
    #[test]
    fn a_dismissed_dialog_leaves_the_item_up_with_a_clear_state() {
        let mut app = App::new();
        app.apply(Event::Launch);
        assert_eq!(app.apply(Event::Dismissed), Vec::<Action>::new());
        assert_eq!(app.phase(), Phase::Idle);
        let menu = app.menu();
        assert_eq!(menu.status.title, DISMISSED_DETAIL);
        assert!(menu.open.hidden, "nothing to open");
        assert!(menu.retry.enabled, "the user may try again");
        assert!(menu.quit.enabled);
        assert!(!menu.status.title.is_empty());
    }

    /// Requirement 2: between the dialog and the engine there is a state that
    /// says what is happening, and the moment an engine answers the row says so
    /// and `打开设置` becomes usable.
    #[test]
    fn an_authorized_start_shows_progress_then_a_usable_settings_row() {
        let mut app = App::new();
        app.apply(Event::Launch);
        assert_eq!(app.apply(Event::Authorized), Vec::<Action>::new());
        assert_eq!(app.phase(), Phase::Starting);
        let starting = app.menu();
        assert_eq!(starting.status.title, STARTING_TITLE);
        assert!(starting.open.hidden);
        assert!(starting.retry.hidden, "a start is in flight");

        app.apply(Event::EngineUp {
            url: Some("http://127.0.0.1:4000/#t=t0k".into()),
            gap: None,
        });
        assert_eq!(app.phase(), Phase::Up);
        let up = app.menu();
        assert_eq!(up.status.title, UP_TITLE);
        assert!(up.open.enabled && !up.open.hidden);
        assert!(up.retry.hidden, "nothing to retry while it runs");
        assert!(up.log.hidden);
    }

    /// Requirement 3 and 7: a start that never comes up becomes a failure with
    /// the log's own first failing line, a named log path, and a retry — and
    /// never an exit.
    #[test]
    fn a_failed_start_keeps_the_item_up_with_the_log_line_and_a_retry() {
        let mut app = App::new();
        app.apply(Event::Launch);
        app.apply(Event::Authorized);
        let line = "tun: utun0: Operation not permitted";
        app.apply(Event::StartupTimeout {
            line: format!("20 秒内没有发布控制端口；{line}"),
        });
        assert_eq!(app.phase(), Phase::Failed);
        let menu = app.menu();
        assert!(
            menu.status.title.starts_with("启动失败：20 秒内没有发布控制端口；"),
            "{}",
            menu.status.title
        );
        assert!(menu.status.title.contains(line), "{}", menu.status.title);
        assert!(!menu.status.hidden && !menu.status.enabled, "a sentence, not a button");
        assert!(menu.retry.enabled && !menu.retry.hidden);
        assert!(!menu.log.hidden);
        assert!(menu.log.title.contains(ENGINE_LOG));
        assert!(menu.open.hidden, "no dead greyed-out settings row");
        assert!(menu.quit.enabled);
        assert_eq!(app.phase(), Phase::Failed, "the app is still running");
    }

    /// An engine that was up and stops answering becomes a failure after two
    /// misses, never a self-exit. A single miss is a busy machine.
    #[test]
    fn a_running_engine_that_stops_answering_is_a_failure_not_an_exit() {
        let mut app = App::attached(Some("http://127.0.0.1:4000/#t=t0k".into()));
        assert_eq!(app.apply(Event::ProbeMiss), Vec::<Action>::new());
        assert_eq!(app.phase(), Phase::Up, "one miss is not a dead engine");
        app.apply(Event::ProbeMiss);
        assert_eq!(app.phase(), Phase::Failed);
        let menu = app.menu();
        assert_eq!(menu.status.title, GONE_DETAIL);
        assert!(menu.retry.enabled);
        assert!(!menu.log.hidden);
    }

    /// An engine that appears after a failure revives the item: the poll is the
    /// truth, not the last thing the user was told.
    #[test]
    fn a_late_engine_revives_the_item() {
        let mut app = App::new();
        app.apply(Event::Launch);
        app.apply(Event::Dismissed);
        app.apply(Event::EngineUp { url: None, gap: None });
        assert_eq!(app.phase(), Phase::Up);
        let menu = app.menu();
        assert_eq!(menu.status.title, UP_NO_TOKEN_TITLE, "an engine with no token is still an engine");
        assert!(menu.open.hidden, "but there is no panel to open");
    }

    /// Requirement 5: every state's `退出` goes through the verified stop first.
    #[test]
    fn quitting_goes_through_the_stop_path_from_every_state() {
        for phase in [
            Phase::Idle,
            Phase::Asking,
            Phase::Starting,
            Phase::Up,
            Phase::Failed,
        ] {
            let mut app = app_in(phase);
            assert_eq!(
                app.apply(Event::Quit),
                vec![Action::StopEngine],
                "{phase:?} quit without stopping"
            );
            assert_eq!(app.phase(), Phase::Stopping);
            assert_eq!(app.menu().status.title, STOPPING_TITLE);
        }
    }

    /// Requirement 5 again, from the other side: the item may close only after
    /// the stop reported that the pid and the port are gone.
    #[test]
    fn the_app_closes_only_after_the_stop_is_confirmed() {
        let mut app = app_in(Phase::Up);
        app.apply(Event::Quit);
        for event in [
            Event::ProbeMiss,
            Event::EngineUp { url: None, gap: None },
            Event::Authorized,
            Event::Dismissed,
            Event::Stopped,
        ] {
            let actions = app.apply(event.clone());
            if event == Event::Stopped {
                assert_eq!(actions, vec![Action::Exit]);
            } else {
                assert!(!actions.contains(&Action::Exit), "{event:?} closed the app early");
            }
        }
        assert_eq!(app.phase(), Phase::Exiting);
        assert!(app.is_finished());
        // And nothing after the exit can do anything: one exit, no second.
        assert_eq!(app.apply(Event::Stopped), Vec::<Action>::new());
        assert_eq!(app.apply(Event::Quit), Vec::<Action>::new());
    }

    /// A stop that could not finish keeps the app and the item: exiting over a
    /// live capture is the failure this design refuses.
    #[test]
    fn a_failed_stop_keeps_the_app_up_and_says_so() {
        let mut app = app_in(Phase::Up);
        app.apply(Event::Quit);
        app.apply(Event::StopFailed {
            line: "engine on 127.0.0.1:4000 did not stop within 20000 ms".into(),
        });
        assert_eq!(app.phase(), Phase::Failed);
        let menu = app.menu();
        assert!(menu.status.title.starts_with("退出失败："), "{}", menu.status.title);
        assert!(menu.retry.enabled, "the user may stop it again");
        assert!(menu.quit.enabled);
    }

    /// Quitting while the dialog is up: the authorization that arrives after
    /// the quit does not turn the item healthy, and the stop path still runs.
    #[test]
    fn an_authorization_that_arrives_after_quit_is_only_stopped() {
        let mut app = App::new();
        app.apply(Event::Launch);
        assert_eq!(app.apply(Event::Quit), vec![Action::StopEngine]);
        assert_eq!(app.apply(Event::Authorized), Vec::<Action>::new());
        assert_eq!(app.phase(), Phase::Stopping);
        assert_eq!(app.apply(Event::Stopped), vec![Action::Exit]);
        assert_eq!(app.phase(), Phase::Exiting);
    }

    /// Every state's row set, in one table: the status always says something,
    /// `打开设置` exists only with a panel, `重试启动` only when a start is
    /// possible, the log only after a failure, and `退出` is always there.
    #[test]
    fn every_state_paints_a_row_set_that_says_what_is_happening() {
        let cases = [
            (Phase::Idle, IDLE_TITLE, false, true, false),
            (Phase::Asking, ASKING_TITLE, false, false, false),
            (Phase::Starting, STARTING_TITLE, false, false, false),
            (Phase::Up, UP_TITLE, true, false, false),
            (Phase::Failed, "启动失败：", false, true, true),
            (Phase::Stopping, STOPPING_TITLE, false, false, false),
            (Phase::Exiting, EXITING_TITLE, false, false, false),
        ];
        for (phase, status, open, retry, log) in cases {
            let mut app = app_in(phase);
            if phase == Phase::Idle {
                app.detail = None;
            }
            if phase == Phase::Failed {
                // The detail is the sentence; the table only checks the prefix.
                app.detail = Some("启动失败：engine died".into());
            }
            if phase == Phase::Exiting {
                app.detail = None;
            }
            let menu = app.menu();
            assert!(
                menu.status.title.starts_with(status),
                "{phase:?}: {}",
                menu.status.title
            );
            assert!(!menu.status.hidden && !menu.status.enabled);
            assert_eq!(!menu.open.hidden, open, "{phase:?} open");
            assert_eq!(menu.retry.hidden, !retry, "{phase:?} retry");
            assert_eq!(!menu.log.hidden, log, "{phase:?} log");
            assert!(menu.quit.enabled && !menu.quit.hidden, "{phase:?} quit");
            assert_eq!(menu.quit.title, QUIT_TITLE);
            if log {
                assert!(menu.log.title.contains(ENGINE_LOG));
            }
        }
    }

    /// The first failing line, not the loudest one: a panic after two progress
    /// lines, an anyhow error, and a plain refusal all read as failures.
    #[test]
    fn the_first_failing_line_is_the_one_reported() {
        let log = "tun: thread start (fake=false)\n\
                   tuning: capturing 203.0.113.0/24\n\
                   thread 'main' panicked at crates/sv-cli/src/main.rs:1:1:\n\
                   called `Result::unwrap()` on an `Err` value\n\
                   note: run with RUST_BACKTRACE=1\n";
        let line = first_failing_line(log).expect("a failing line");
        assert!(line.starts_with("thread 'main' panicked"), "{line}");

        assert_eq!(
            first_failing_line("relay-mac: utun0: Operation not permitted\n").as_deref(),
            Some("relay-mac: utun0: Operation not permitted")
        );
        assert_eq!(
            first_failing_line("engine: single-instance lock refused\n").as_deref(),
            Some("engine: single-instance lock refused")
        );
    }

    /// A log with nothing to blame still names its last line, and a log that
    /// holds only our marker yields the sentence that says the log is empty —
    /// never a blank row.
    #[test]
    fn no_failing_line_still_gives_the_menu_a_sentence() {
        assert_eq!(
            first_failing_line("engine: start pid=1 tun=true tray=true\n").as_deref(),
            Some("engine: start pid=1 tun=true tray=true")
        );
        assert_eq!(first_failing_line(""), None);
        assert_eq!(first_failing_line("== smartvpn engine start ==\n"), None);
        let sentence = startup_failure_line("== smartvpn engine start ==\n");
        assert!(sentence.contains(ENGINE_LOG), "{sentence}");
    }

    /// Only a line that means the process is ending fails a start early; an
    /// engine that merely logs a warning keeps its full budget.
    #[test]
    fn only_a_fatal_line_fails_a_start_early() {
        assert_eq!(
            fatal_line("panicked at src/main.rs:1:1").as_deref(),
            Some("panicked at src/main.rs:1:1")
        );
        assert_eq!(
            fatal_line("Error: cannot claim the engine lock").as_deref(),
            Some("Error: cannot claim the engine lock")
        );
        assert_eq!(
            fatal_line("2026-11-29T00:00:00Z ERROR sv_net: one probe round failed"),
            None,
            "a routine tracing error is not a dead process"
        );
        assert_eq!(
            fatal_line("control: port 0 unavailable, picking a fresh one"),
            None
        );
    }

    /// The attempt's slice starts after the offset taken before the dialog, so
    /// a previous run's failure is never reported for this one.
    #[test]
    fn an_attempt_reads_only_its_own_part_of_the_log() {
        let log = "old failure: cannot open utun9\n== smartvpn engine start ==\nnew: working\n";
        let offset = log.find("== smartvpn engine start ==").unwrap() as u64;
        let slice = attempt_slice(log.as_bytes(), offset);
        assert!(!slice.contains("utun9"), "{slice}");
        assert!(slice.contains("new: working"), "{slice}");
        // An offset past the end (the log was rotated) is the same as no slice.
        assert_eq!(attempt_slice(log.as_bytes(), 9_999), "");
    }

    /// The pid marker is read exactly, and it never counts as a reason: it is
    /// our own line, so `first_failing_line` skips it like the start marker.
    #[test]
    fn the_attempt_pid_is_read_from_its_own_marker() {
        let log = "== smartvpn engine start 2026-11-29T00:00:00Z ==\n\
                   == smartvpn engine pid=4242 ==\n\
                   engine: start pid=4242 tun=true tray=true\n";
        assert_eq!(attempt_pid(log), Some(4242));
        assert_eq!(attempt_pid("== smartvpn engine start ==\n"), None);
        assert_eq!(attempt_pid("== smartvpn engine pid=not-a-pid ==\n"), None);
        assert_eq!(
            first_failing_line(log).as_deref(),
            Some("engine: start pid=4242 tun=true tray=true"),
            "the pid marker is ours, not a failing line"
        );
    }

    /// One row, not a paragraph: a long or multi-line reason is flattened and
    /// cut, and the cut is visible.
    #[test]
    fn a_reason_is_one_readable_line() {
        assert_eq!(
            one_line("relay-mac:  utun0:\n\tOperation    not permitted"),
            "relay-mac: utun0: Operation not permitted"
        );
        let long = "x".repeat(DETAIL_CHARS + 20);
        let cut = one_line(&long);
        assert_eq!(cut.chars().count(), DETAIL_CHARS + 1, "the ellipsis is counted");
        assert!(cut.ends_with('…'));
    }
}
