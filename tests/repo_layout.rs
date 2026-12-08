//! Mechanical enforcement of repository test-source and SQL layout conventions.
use std::{fs, path::Path};

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn production_src_contains_no_inline_tests() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut violations = Vec::new();
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let body = fs::read_to_string(&path).unwrap();
        let has_test_attr = body.contains("#[test]") || body.contains("#[tokio::test");
        let has_inline_mod = body
            .lines()
            .any(|line| line.trim_start().starts_with("mod tests {"));
        if has_test_attr || has_inline_mod {
            violations.push(path.display().to_string());
        }
    }
    assert!(
        violations.is_empty(),
        "inline tests found under src/ (move to tests/unit/ with #[path]): {violations:?}"
    );
}
