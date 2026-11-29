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
#[cfg(test)]
mod tests {
    use super::*;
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
