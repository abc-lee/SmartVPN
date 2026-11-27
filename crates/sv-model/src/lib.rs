/// The one-file-per-machine lock: an exclusive `flock` the kernel releases when
/// its holder ends, however it ends.
#[cfg(unix)]
pub mod file_lock;

pub mod atomic_file;
pub mod config_lock;
pub mod paths;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

pub type NodeId = u16;
pub type GroupId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Builtin {
    Direct,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    Node(NodeId),
    Group(GroupId),
    Builtin(Builtin),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub cost_multiplier: u32,
    pub cred_fp: u64,
}

impl Node {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: NodeId,
        name: String,
        server: String,
        port: u16,
        password: String,
        sni: String,
        skip_cert_verify: bool,
    ) -> Self {
        let cost_multiplier = parse_multiplier(&name).unwrap_or(1);
        let cred_fp = cred_fingerprint(&server, port, &password, &sni);
        Self {
            id,
            name,
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            cost_multiplier,
            cred_fp,
        }
    }
}

pub fn cred_fingerprint(server: &str, port: u16, password: &str, sni: &str) -> u64 {
    let mut h = DefaultHasher::new();
    server.hash(&mut h);
    port.hash(&mut h);
    password.hash(&mut h);
    sni.hash(&mut h);
    h.finish()
}

/// Real nodes carry a `| <N>x` cost-multiplier suffix; pseudo nodes
/// (account info / contact / time) do not.
pub fn parse_multiplier(name: &str) -> Option<u32> {
    let (_, tail) = name.rsplit_once('|')?;
    let digits = tail.trim().strip_suffix('x')?.trim();
    digits.parse().ok()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionMeta {
    pub account: Option<String>,
    pub plan: Option<String>,
    pub expires_in_days: Option<u32>,
    pub traffic_total: Option<u64>,
    pub traffic_left: Option<u64>,
    pub reset_day: Option<u32>,
    pub server_time: Option<String>,
    pub contact: Vec<(String, String)>,
    pub unparsed: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    Auto,
    Fallback,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<Member>,
    pub dropped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseRule {
    pub raw: String,
    pub kind: String,
    pub value: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub nodes: Vec<Node>,
    pub groups: Vec<Group>,
    pub meta: SubscriptionMeta,
    pub base_rules: Vec<BaseRule>,
    pub fetched_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplier_parsed_from_real_names() {
        assert_eq!(parse_multiplier("hk-example-1 | tier-a | 2x"), Some(2));
        assert_eq!(parse_multiplier("tr-example-3 | tier-c | 0x"), Some(0));
        assert_eq!(
            parse_multiplier("jp-example-4 | tier-d | 3x"),
            Some(3)
        );
    }

    #[test]
    fn pseudo_nodes_have_no_multiplier() {
        assert_eq!(parse_multiplier("----- 账号信息 -----"), None);
        assert_eq!(parse_multiplier("登录账号: user@example.com"), None);
        assert_eq!(parse_multiplier("🏳️‍🌈 流量重置: 每月1日 200G，剩余200G"), None);
        assert_eq!(parse_multiplier("豪华套餐: 剩余123天"), None);
        // Future pseudo wording containing '|' must not be mistaken for a node.
        assert_eq!(parse_multiplier("某节点 | 流量: 剩余 1.5T"), None);
    }

    #[test]
    fn cred_fingerprint_tracks_credentials_not_name() {
        let a = cred_fingerprint("1.2.3.4", 36128, "pw1", "v.qq.com");
        let b = cred_fingerprint("1.2.3.4", 36131, "pw1", "v.qq.com");
        let c = cred_fingerprint("1.2.3.4", 36128, "pw2", "v.qq.com");
        assert_ne!(a, b, "port change must change the fingerprint");
        assert_ne!(a, c, "password change must change the fingerprint");
        assert_eq!(a, cred_fingerprint("1.2.3.4", 36128, "pw1", "v.qq.com"));
    }
}
