//! Compiled-code similarity: use the optimising compiler as a normaliser.
//!
//! At -O2 identifier names vanish, dead code is eliminated, for/while are lowered to the same
//! branches and small helpers are inlined. Comparing opcode n-grams of the student's own functions
//! therefore resists renaming, dead-code insertion, loop rewrites and function splitting.
use crate::util::{fnv, jaccard};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

const SKIP: &[&str] = &[
    "_start",
    "_init",
    "_fini",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "codesim_marker",
    "_dl_relocate_static_pie",
    "call_weak_fn",
];
const NOISE: &[&str] = &["nop", "nopw", "nopl", "endbr64", "data16", "cs", "xchg", "bti", "paciasp", "autiasp", "udf"];

pub fn parse_objdump(out: &str) -> Vec<Vec<String>> {
    static RES: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (func_re, insn_re, target_re) = RES.get_or_init(|| {
        (
            Regex::new(r"^[0-9a-f]+ <([^>]+)>:$").unwrap(),
            Regex::new(r"^\s*[0-9a-f]+:\s+(\S+)(?:\s+(.*))?$").unwrap(),
            Regex::new(r"<([^>+]+)(?:\+0x[0-9a-f]+)?>").unwrap(),
        )
    });
    let mut funcs: Vec<Vec<String>> = Vec::new();
    let mut active = false;
    for line in out.lines() {
        if let Some(m) = func_re.captures(line) {
            active = !SKIP.contains(&m[1].split('.').next().unwrap_or(""));
            if active {
                funcs.push(Vec::new());
            }
            continue;
        }
        if !active {
            continue;
        }
        let Some(im) = insn_re.captures(line) else { continue };
        let op = &im[1];
        if NOISE.contains(&op) {
            continue;
        }
        // x86: call ; arm64: bl / blr
        let tok = if op.starts_with("call") || op == "bl" || op == "blr" {
            let tgt =
                im.get(2).and_then(|r| target_re.captures(r.as_str())).map(|c| c[1].to_string()).unwrap_or_default();
            // library calls keep their (mangled) symbol; internal calls are anonymous
            if tgt.contains("@plt") {
                format!("call:{}", tgt.split('@').next().unwrap_or(""))
            } else {
                "call:internal".into()
            }
        } else {
            op.to_string()
        };
        funcs.last_mut().unwrap().push(tok);
    }
    funcs.retain(|f| !f.is_empty());
    funcs
}

/// Per-function opcode sequences of the user code in .text (None if objdump is unavailable).
pub fn opcode_seq(exe: &Path) -> Option<Vec<Vec<String>>> {
    let out = Command::new("objdump").args(["-d", "-j", ".text", "--no-show-raw-insn"]).arg(exe).output().ok()?;
    out.status.success().then(|| parse_objdump(&String::from_utf8_lossy(&out.stdout)))
}

pub fn opcode_grams(funcs: &[Vec<String>], n: usize) -> HashSet<u64> {
    let mut g = HashSet::new();
    for f in funcs {
        if f.len() < n {
            g.insert(fnv(f.iter()));
        } else {
            g.extend(f.windows(n).map(|w| fnv(w.iter())));
        }
    }
    g
}

pub fn asm_similarity(a: Option<&HashSet<u64>>, b: Option<&HashSet<u64>>) -> Option<f64> {
    Some(jaccard(a?, b?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objdump_parse() {
        let txt = "0000000000001180 <main>:\n    1180:\tendbr64\n    1184:\tpush   %r14\n    1186:\tcall   1110 <_ZNSirsERi@plt>\n    118b:\tcall   1300 <_Z4sortPiS_>\n    1190:\tjne    1195 <main+0x15>\n00000000000011a0 <_start>:\n    11a0:\txor    %ebp,%ebp\n";
        let f = parse_objdump(txt);
        assert_eq!(f, vec![vec!["push", "call:_ZNSirsERi", "call:internal", "jne"]]);
    }
}
