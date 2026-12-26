//! Text from submissions and rule files must reach the workbook as strings, never as formulas.
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn submission_and_rule_text_never_becomes_a_formula() {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("report-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("subs")).unwrap();
    // the second line of the initialiser starts with '=', and rule hits quote whole lines
    let code = "int main(){\n  int x\n=41+1; // PAYLOAD\n  return x;\n}\n";
    fs::write(d.join("subs/=1+1.cpp"), code).unwrap();
    fs::write(d.join("subs/b.cpp"), code).unwrap();
    let rule = r#"{"rules":[{"id":"=2+2","desc":"=HYPERLINK(\"http://x\",\"y\")","type":"regex","pattern":"PAYLOAD","on":"raw"}]}"#;
    fs::write(d.join("rules.json"), rule).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_codesim"))
        .arg(d.join("subs"))
        .args(["--static-only", "--allow-unprivileged", "--no-lint", "--rules"])
        .arg(d.join("rules.json"))
        .arg("--out")
        .arg(d.join("r.xlsx"))
        .env("HOME", &d)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let unzip = |member: &str| {
        let out = Command::new("unzip").arg("-p").arg(d.join("r.xlsx")).arg(member).output().expect("unzip");
        String::from_utf8(out.stdout).unwrap()
    };
    let strings = unzip("xl/sharedStrings.xml");
    for payload in ["=41+1; // PAYLOAD", "=1+1", "=2+2", "=HYPERLINK("] {
        assert!(strings.contains(payload), "{payload} is missing from the string table");
    }
    let sheets = unzip("xl/worksheets/*.xml");
    let formulas: Vec<&str> = sheets.split("<f>").skip(1).filter_map(|s| s.split("</f>").next()).collect();
    assert!(!formulas.is_empty());
    for f in formulas {
        for payload in ["41+1", "1+1", "2+2", "HYPERLINK", "PAYLOAD"] {
            assert!(!f.contains(payload), "submission text in a formula: {f}");
        }
    }
    fs::remove_dir_all(&d).unwrap();
}
