use std::fs;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, root, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.push((rel.to_string_lossy().replace('\\', "/"), path));
        }
    }
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(ui_embedded)");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist = manifest.join("ui-dist");
    println!("cargo:rerun-if-changed=ui-dist");

    let mut files = Vec::new();
    walk(&dist, &dist, &mut files);

    let mut code = String::from("static ASSETS: &[(&str, &[u8])] = &[\n");
    if files.is_empty() {
        // Without a built UI the binary still compiles and serves a hint page.
        code.push_str("(\"policy.html\", PLACEHOLDER_HTML.as_bytes()),\n");
    } else {
        println!("cargo:rustc-cfg=ui_embedded");
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, abs) in files {
            // A zero-length asset means a truncated build, not an empty file we
            // want to ship: fail loudly instead of serving a blank page.
            match fs::metadata(&abs) {
                Ok(m) if m.len() == 0 => panic!(
                    "ui-dist/{rel} is empty — refusing to embed a blank asset (rebuild the UI)"
                ),
                Ok(_) => {}
                Err(e) => panic!("ui-dist/{rel}: {e}"),
            }
            code.push_str(&format!("({rel:?}, include_bytes!({abs:?})),\n"));
        }
    }
    code.push_str("];\n");

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("assets.rs");
    fs::write(out, code).expect("write generated assets");
}
