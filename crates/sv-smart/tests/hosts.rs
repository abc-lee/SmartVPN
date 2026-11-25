//! Byte-exact tests for the managed hosts section. Pure: no filesystem.

use sv_smart::{block, clear, conflicts, merge, validate_names, Entry, END_MARKER, START_MARKER};

fn entry(ip: &str, names: &[&str]) -> Entry {
    Entry {
        ip: ip.parse().expect("ip"),
        names: names.iter().map(|name| (*name).to_string()).collect(),
    }
}

#[test]
fn block_is_sorted_and_unbracketed() {
    let entries = vec![
        entry("2001:db8::1", &["b.example.com"]),
        entry("203.0.113.9", &["a.example.com"]),
    ];
    assert_eq!(
        block(&entries),
        "# >>> SmartVPN smart-routing (managed) >>>\n203.0.113.9\ta.example.com\n2001:db8::1\tb.example.com\n# <<< SmartVPN smart-routing <<<\n"
    );
}

#[test]
fn an_empty_entry_list_produces_no_markers() {
    assert_eq!(block(&[]), "");
}

#[test]
fn an_empty_block_leaves_the_file_untouched() {
    let before = "127.0.0.1 localhost\r\n";
    assert_eq!(merge(before, ""), before);
}

#[test]
fn merge_appends_with_one_blank_line_and_clear_restores_the_bytes() {
    let before = "127.0.0.1 localhost\r\n# 中文注释\r\n";
    let merged = merge(before, &block(&[entry("203.0.113.9", &["a.example.com"])]));
    assert_eq!(
        merged,
        "127.0.0.1 localhost\r\n# 中文注释\r\n\r\n# >>> SmartVPN smart-routing (managed) >>>\r\n203.0.113.9\ta.example.com\r\n# <<< SmartVPN smart-routing <<<\r\n"
    );
    assert_eq!(clear(&merged), before);
}

#[test]
fn merge_into_an_empty_file_has_no_leading_blank_line() {
    let merged = merge("", &block(&[entry("203.0.113.9", &["a.example.com"])]));
    assert!(merged.starts_with(START_MARKER));
    assert_eq!(clear(&merged), "");
}

#[test]
fn merge_into_a_file_without_trailing_newline() {
    let merged = merge(
        "127.0.0.1 localhost",
        &block(&[entry("203.0.113.9", &["a.example.com"])]),
    );
    assert_eq!(
        merged,
        "127.0.0.1 localhost\n\n# >>> SmartVPN smart-routing (managed) >>>\n203.0.113.9\ta.example.com\n# <<< SmartVPN smart-routing <<<\n"
    );
}

#[test]
fn merge_is_idempotent() {
    let before = "127.0.0.1 localhost\r\n";
    let section = block(&[entry("203.0.113.9", &["a.example.com"])]);
    let once = merge(before, &section);
    assert_eq!(merge(&once, &section), once);
}

#[test]
fn a_truncated_section_is_replaced() {
    let before = format!("127.0.0.1 localhost\r\n\r\n{START_MARKER}\r\n203.0.113.9\ta.example.com\r\n");
    let merged = merge(&before, &block(&[entry("203.0.113.10", &["a.example.com"])]));
    assert!(merged.contains("203.0.113.10"));
    assert!(!merged.contains("203.0.113.9\t"));
    assert_eq!(merged.matches(START_MARKER).count(), 1);
    assert_eq!(merged.matches(END_MARKER).count(), 1);
}

#[test]
fn lf_only_files_stay_lf() {
    let merged = merge("127.0.0.1 localhost\n", &block(&[entry("203.0.113.9", &["a.example.com"])]));
    assert!(!merged.contains('\r'));
}

#[test]
fn conflicts_are_exact_tokens_outside_the_section() {
    let existing = format!(
        "203.0.113.9 a.example.com\r\n# b.example.com is only mentioned\r\n\r\n{START_MARKER}\r\n203.0.113.9\tc.example.com\r\n{END_MARKER}\r\n"
    );
    let found = conflicts(
        &existing,
        &[
            "a.example.com".to_string(),
            "A.EXAMPLE.COM".to_string(),
            "b.example.com".to_string(),
            "c.example.com".to_string(),
        ],
    );
    assert_eq!(found, vec!["a.example.com".to_string()]);
}

#[test]
fn a_user_suffix_entry_does_not_conflict_with_a_subdomain() {
    let existing = "203.0.113.9 app.example.com\r\n";
    let found = conflicts(existing, &["api.app.example.com".to_string()]);
    assert!(found.is_empty());
}

#[test]
fn validate_names_rejects_record_corrupting_names() {
    for bad in [
        "",
        "localhost",
        "a..b",
        ".a.example",
        "a.example.",
        "a#b.example",
        "a:b.example",
        "a/b.example",
        "a b.example",
        "*",
        "*.example.com",
        "-a.example.com",
        "a-.example.com",
        "中.example.com",
        &format!("{}.example.com", "a".repeat(64)),
    ] {
        assert!(
            validate_names(&[bad.to_string()]).is_err(),
            "{bad:?} should be rejected"
        );
    }
    assert!(validate_names(&["a.example.com".to_string()]).is_ok());
    assert!(validate_names(&["a-b.example.co.uk".to_string()]).is_ok());
}
