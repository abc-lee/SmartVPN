mod net;
mod staging;

use super::*;

fn manifest(version: &str, tag: &str, sha256: &str) -> String {
    format!(
        r#"{{
  "product": "SmartVPN",
  "version": "{version}",
  "tag": "{tag}",
  "commit": "0123456789ab",
  "published_at": "2026-11-25T00:00:00Z",
  "assets": {{
    "win-x64": {{
      "name": "SmartVPN-v{version}-win-x64.zip",
      "url": "https://example.invalid/SmartVPN-v{version}-win-x64.zip",
      "sha256": "{sha256}",
      "size": 1234
    }}
  }}
}}"#
    )
}

fn keypair() -> (String, String) {
    generate_keypair()
}

#[test]
fn a_signed_manifest_round_trips() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.0", &"ab".repeat(32));
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();

    let parsed = verify_and_parse(body.as_bytes(), &sig, &public).unwrap();

    assert_eq!(parsed.product, "SmartVPN");
    assert_eq!(parsed.version, "0.1.0");
    assert_eq!(parsed.assets["win-x64"].size, 1234);
}

#[test]
fn editing_a_signed_manifest_is_rejected() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.0", &"ab".repeat(32));
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();
    let tampered = body.replace("\"0.1.0\"", "\"0.1.1\"");

    let err = verify_and_parse(tampered.as_bytes(), &sig, &public).unwrap_err();

    assert!(matches!(err, Error::Signature));
}

#[test]
fn a_bad_signature_is_rejected() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.0", &"ab".repeat(32));
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();
    let mut bytes = sig.into_bytes();
    bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };

    let err = verify_and_parse(
        body.as_bytes(),
        std::str::from_utf8(&bytes).unwrap(),
        &public,
    )
    .unwrap_err();

    assert!(matches!(err, Error::Signature));
}

#[test]
fn a_signed_manifest_with_a_bad_hash_is_rejected() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.0", "not-a-sha256");
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();

    let err = verify_and_parse(body.as_bytes(), &sig, &public).unwrap_err();

    assert!(matches!(err, Error::Hash));
}

#[test]
fn a_version_must_match_its_tag() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.1", &"ab".repeat(32));
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();

    let err = verify_and_parse(body.as_bytes(), &sig, &public).unwrap_err();

    assert!(matches!(err, Error::Tag));
}

#[test]
fn only_a_strictly_newer_version_is_an_update() {
    assert!(is_newer("0.1.1", "0.1.0").unwrap());
    assert!(!is_newer("0.1.0", "0.1.0").unwrap());
    assert!(!is_newer("0.0.9", "0.1.0").unwrap());
    assert!(is_newer("0.1.1", "not-a-version").is_err());
}

#[test]
fn the_compiled_release_key_is_a_valid_ed25519_key() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let bytes = STANDARD.decode(PUBLIC_KEY_B64.trim()).expect("base64");
    let bytes: [u8; 32] = bytes.try_into().expect("32-byte public key");
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).expect("valid ed25519 key");
}

#[test]
fn an_asset_target_cannot_escape_the_updates_directory() {
    let (secret, public) = keypair();
    let body = manifest("0.1.0", "v0.1.0", &"ab".repeat(32)).replace("\"win-x64\"", "\"../evil\"");
    let sig = sign_bytes(body.as_bytes(), &secret).unwrap();

    let err = verify_and_parse(body.as_bytes(), &sig, &public).unwrap_err();

    assert!(matches!(err, Error::AssetName));
}

#[test]
fn the_embedded_release_key_verifies_a_real_manifest() {
    let body = include_bytes!("../fixtures/latest.json");
    let signature = include_str!("../fixtures/latest.json.sig");

    let manifest = verify(body, signature.trim()).expect("embedded release key verifies");

    assert_eq!(manifest.version, "0.1.0");
}
