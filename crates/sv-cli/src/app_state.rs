//! macOS launch decisions and menu state.
use crate::platform_mac::Privilege;
pub const ENGINE_LOG: &str = "/var/log/smartvpn-engine.log";
const DETAIL_CHARS: usize = 120;
const MISSES_BEFORE_GONE: u8 = 2;
pub const IDLE_TITLE: &str = "未启动";
pub const DISMISSED_DETAIL: &str = "未启动：已取消管理员授权";
pub const ASKING_TITLE: &str = "正在请求管理员授权…";
pub const STARTING_TITLE: &str = "正在启动引擎…";
pub const UP_TITLE: &str = "引擎运行中";
pub const UP_NO_CAPTURE: &str = "引擎运行中，未接管流量：";
pub const UP_NO_TOKEN_TITLE: &str = "引擎运行中（没有可用的控制令牌）";
pub const GONE_DETAIL: &str = "引擎已退出：控制端口不再响应";
pub const STOPPING_TITLE: &str = "正在停止引擎…";
pub const EXITING_TITLE: &str = "正在退出…";
pub const OPEN_TITLE: &str = "打开设置";
pub const RETRY_TITLE: &str = "重试启动";
pub const QUIT_TITLE: &str = "退出";
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LaunchMode { InProcess, Attach, Ask }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LaunchPlan { InProcess, Attach, Ask, DropAndSpawn }
fn launch_plan(privilege: Privilege, live: bool, helper: bool) -> LaunchPlan {
    match privilege {
        Privilege::Root => LaunchPlan::InProcess,
        // A setuid *app* binary cannot host AppKit; the privilege belongs to the
        // bundled helper, so this case only means "spawn the helper".
        Privilege::Setuid => LaunchPlan::DropAndSpawn,
        Privilege::Unprivileged if live => LaunchPlan::Attach,
        // The helper already carries root: start it directly, no dialog.
        Privilege::Unprivileged if helper => LaunchPlan::DropAndSpawn,
        Privilege::Unprivileged => LaunchPlan::Ask,
    }
}
/// Drop setuid privilege before AppKit; `Attach` then tells the controller to
/// spawn the privileged child instead of attaching or asking.
pub fn decide(privilege: Privilege, live: bool, helper: bool) -> LaunchMode {
    match launch_plan(privilege, live, helper) {
        LaunchPlan::InProcess => LaunchMode::InProcess,
        LaunchPlan::Attach => LaunchMode::Attach,
        LaunchPlan::Ask => LaunchMode::Ask,
        LaunchPlan::DropAndSpawn => {
            crate::app_launch_mac::prepare_setuid();
            LaunchMode::Attach
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase { Idle, Asking, Starting, Up, Failed, Stopping, Exiting }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action { Ask, StopEngine, Exit }
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    Launch, Retry, Authorized, Dismissed,
    AskFailed { line: String },
    EngineUp { url: Option<String>, gap: Option<String> },
    ProbeMiss,
    StartupFailed { line: String },
    StartupTimeout { line: String },
    Quit, Stopped,
    StopFailed { line: String },
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Row { pub title: String, pub enabled: bool, pub hidden: bool }
impl Row {
    fn shown(title: impl Into<String>, enabled: bool) -> Self { Self { title: title.into(), enabled, hidden: false } }
    fn hidden(title: impl Into<String>) -> Self { Self { title: title.into(), enabled: false, hidden: true } }
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Menu { pub status: Row, pub open: Row, pub retry: Row, pub log: Row, pub quit: Row }
#[derive(Clone, Debug)]
pub struct App { phase: Phase, url: Option<String>, detail: Option<String>, gap: Option<String>, misses: u8 }
impl App {
    pub const fn new() -> Self { Self { phase: Phase::Idle, url: None, detail: None, gap: None, misses: 0 } }
    pub fn attached(url: Option<String>) -> Self { Self { phase: Phase::Up, url, detail: None, gap: None, misses: 0 } }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn url(&self) -> Option<&str> { self.url.as_deref() }
    pub fn retry_allowed(&self) -> bool { matches!(self.phase, Phase::Idle | Phase::Failed) }
    pub fn is_finished(&self) -> bool { self.phase == Phase::Exiting }
    pub fn apply(&mut self, event: Event) -> Option<Action> {
        match event {
            Event::Launch | Event::Retry if self.retry_allowed() => {
                self.phase = Phase::Asking; self.url = None; self.detail = None; self.gap = None; self.misses = 0;
                Some(Action::Ask)
            }
            Event::Authorized if self.phase == Phase::Asking => { self.phase = Phase::Starting; self.detail = None; None }
            Event::Dismissed if self.phase == Phase::Asking => {
                self.phase = Phase::Idle; self.url = None; self.detail = Some(DISMISSED_DETAIL.into()); None
            }
            Event::AskFailed { line } if matches!(self.phase, Phase::Asking | Phase::Starting) => { self.fail(line); None }
            Event::EngineUp { url, gap } if !matches!(self.phase, Phase::Stopping | Phase::Exiting) => {
                self.phase = Phase::Up; self.url = url; self.gap = gap; self.detail = None; self.misses = 0; None
            }
            Event::ProbeMiss if self.phase == Phase::Up => {
                self.misses = self.misses.saturating_add(1);
                if self.misses >= MISSES_BEFORE_GONE {
                    self.phase = Phase::Failed; self.url = None; self.gap = None; self.detail = Some(GONE_DETAIL.into());
                }
                None
            }
            Event::StartupFailed { line } | Event::StartupTimeout { line }
                if matches!(self.phase, Phase::Asking | Phase::Starting) => { self.fail(line); None }
            Event::StopFailed { line } if self.phase == Phase::Stopping => {
                self.phase = Phase::Failed; self.url = None;
                self.detail = Some(truncate(&format!("退出失败：{line}；引擎可能仍在运行"))); None
            }
            Event::Quit if !matches!(self.phase, Phase::Stopping | Phase::Exiting) => {
                self.phase = Phase::Stopping; Some(Action::StopEngine)
            }
            Event::Stopped if self.phase == Phase::Stopping => {
                self.phase = Phase::Exiting; self.url = None; Some(Action::Exit)
            }
            _ => None,
        }
    }
    fn fail(&mut self, line: String) {
        self.phase = Phase::Failed; self.url = None; self.gap = None; self.misses = 0;
        self.detail = Some(truncate(&format!("启动失败：{line}")));
    }
    fn status(&self) -> String {
        match self.phase {
            Phase::Idle | Phase::Failed => self.detail.clone().unwrap_or_else(|| IDLE_TITLE.into()),
            Phase::Asking => ASKING_TITLE.into(), Phase::Starting => STARTING_TITLE.into(),
            Phase::Up if self.gap.is_some() => format!("{UP_NO_CAPTURE}{}", self.gap.as_deref().unwrap_or_default()),
            Phase::Up if self.url.is_some() => UP_TITLE.into(), Phase::Up => UP_NO_TOKEN_TITLE.into(),
            Phase::Stopping => STOPPING_TITLE.into(), Phase::Exiting => EXITING_TITLE.into(),
        }
    }
    pub fn menu(&self) -> Menu {
        let open = self.url.as_ref().map_or_else(|| Row::hidden(OPEN_TITLE), |_| Row::shown(OPEN_TITLE, true));
        let retry = if self.retry_allowed() { Row::shown(RETRY_TITLE, true) } else { Row::hidden(RETRY_TITLE) };
        let title = format!("日志：{ENGINE_LOG}");
        let log = if self.phase == Phase::Failed { Row::shown(title, false) } else { Row::hidden(title) };
        Menu { status: Row::shown(self.status(), false), open, retry, log, quit: Row::shown(QUIT_TITLE, true) }
    }
}
impl Default for App { fn default() -> Self { Self::new() } }
fn truncate(text: &str) -> String {
    let mut chars = text.chars(); let mut out: String = chars.by_ref().take(DETAIL_CHARS).collect();
    if chars.next().is_some() { out.push('…'); } out
}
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
        assert_eq!(decide(Root, false, false), LaunchMode::InProcess);
        assert_eq!(decide(Setuid, false, false), LaunchMode::Attach);
        assert_eq!(decide(Root, true, false), LaunchMode::InProcess, "root keeps the engine in-process");
        assert_eq!(decide(Unprivileged, true, false), LaunchMode::Attach);
        assert_eq!(decide(Unprivileged, false, false), LaunchMode::Ask);
    }

    /// Requirement 1: one authorization, one owner, and the item says so while
    /// the dialog is up.
    #[test]
    fn a_launch_asks_exactly_once() {
        let mut app = App::new();
        assert_eq!(app.phase(), Phase::Idle);
        assert_eq!(app.apply(Event::Launch), Some(Action::Ask));
        assert_eq!(app.phase(), Phase::Asking);
        assert_eq!(app.menu().status.title, ASKING_TITLE);
    }

    /// A second launch request for the start already in flight is not a second
    /// authorization. This is the shape the tray's old "ensure" path had, and
    /// the reason a double-click could ask twice.
    #[test]
    fn a_second_launch_request_never_asks_again() {
        let mut app = App::new();
        assert_eq!(app.apply(Event::Launch), Some(Action::Ask));
        for _ in 0..3 {
            assert_eq!(app.apply(Event::Launch), None);
            assert_eq!(app.apply(Event::Retry), None);
        }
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
                let action = app.apply(event.clone());
                assert_ne!(
                    action,
                    Some(Action::Ask),
                    "{phase:?} + {event:?} asked a dialog"
                );
            }
        }
    }

    /// A retry is the user's own next attempt, so it asks once — and only once,
    /// however many facts arrive while it runs.
    #[test]
    fn a_retry_asks_once_in_its_own_attempt() {
        let mut app = app_in(Phase::Failed);
        assert_eq!(app.apply(Event::Retry), Some(Action::Ask));
        for event in all_events() {
            if matches!(event, Event::Launch | Event::Retry) {
                continue;
            }
            assert_ne!(app.apply(event), Some(Action::Ask));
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
        assert_eq!(app.apply(Event::Dismissed), None);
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
        assert_eq!(app.apply(Event::Authorized), None);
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
        assert_eq!(app.apply(Event::ProbeMiss), None);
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
                Some(Action::StopEngine),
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
                assert_eq!(actions, Some(Action::Exit));
            } else {
                assert_ne!(actions, Some(Action::Exit), "{event:?} closed the app early");
            }
        }
        assert_eq!(app.phase(), Phase::Exiting);
        assert!(app.is_finished());
        // And nothing after the exit can do anything: one exit, no second.
        assert_eq!(app.apply(Event::Stopped), None);
        assert_eq!(app.apply(Event::Quit), None);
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
        assert_eq!(app.apply(Event::Quit), Some(Action::StopEngine));
        assert_eq!(app.apply(Event::Authorized), None);
        assert_eq!(app.phase(), Phase::Stopping);
        assert_eq!(app.apply(Event::Stopped), Some(Action::Exit));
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

    #[test]
    fn launch_plan_drops_and_spawns_setuid_without_asking() {
        assert_eq!(launch_plan(Privilege::Root, false, false), LaunchPlan::InProcess);
        assert_eq!(launch_plan(Privilege::Setuid, false, false), LaunchPlan::DropAndSpawn);
        assert_eq!(launch_plan(Privilege::Setuid, true, false), LaunchPlan::DropAndSpawn);
        assert_eq!(launch_plan(Privilege::Unprivileged, true, false), LaunchPlan::Attach);
        // A privileged helper means the engine starts without a dialog.
        assert_eq!(launch_plan(Privilege::Unprivileged, false, true), LaunchPlan::DropAndSpawn);
        assert_eq!(launch_plan(Privilege::Unprivileged, false, false), LaunchPlan::Ask);
    }
    #[test]
    fn one_launch_asks_once_and_quit_stops_before_exit() {
        let mut app = App::new();
        assert_eq!(app.apply(Event::Launch), Some(Action::Ask)); assert_eq!(app.apply(Event::Launch), None);
        assert_eq!(app.menu().status.title, ASKING_TITLE); app.apply(Event::Authorized);
        assert_eq!(app.menu().status.title, STARTING_TITLE);
        app.apply(Event::EngineUp { url: Some("http://127.0.0.1:4000".into()), gap: None });
        assert_eq!(app.menu().status.title, UP_TITLE); assert!(app.menu().open.enabled);
        assert_eq!(app.apply(Event::Quit), Some(Action::StopEngine)); assert_eq!(app.menu().status.title, STOPPING_TITLE);
        assert_eq!(app.apply(Event::Stopped), Some(Action::Exit)); assert!(app.is_finished());
        assert_eq!(app.apply(Event::Stopped), None);
    }
    #[test]
    fn failures_stay_visible_with_a_reason_retry_and_quit() {
        let mut app = App::new(); app.apply(Event::Launch); app.apply(Event::Authorized);
        app.apply(Event::StartupFailed { line: "utun: Operation not permitted".into() });
        let menu = app.menu(); assert_eq!(menu.status.title, "启动失败：utun: Operation not permitted");
        assert!(menu.open.hidden && menu.retry.enabled && !menu.log.hidden && menu.quit.enabled);
        assert_eq!(app.phase(), Phase::Failed);
    }

}
