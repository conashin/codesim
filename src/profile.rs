//! Callgrind profile parsing: library-API call birthmark + instruction-count fingerprint.
//!
//! For small student programs the syscall trace is nearly identical for every solution. Library
//! calls made by the student's own functions and the instructions spent in them are far more
//! discriminative behavioural signals (cf. Schuler et al., API call birthmarks).
use std::collections::{HashMap, HashSet};
use std::path::Path;

const IGNORE_USER_FN: &[&str] = &[
    "codesim_marker",
    "_start",
    "_init",
    "_fini",
    "frame_dummy",
    "register_tm_clones",
    "deregister_tm_clones",
    "__do_global_dtors_aux",
    "__libc_csu_init",
    "call_weak_fn",
];

#[derive(Clone, Debug, Default)]
pub struct CgProfile {
    pub ok: bool,
    pub ir_total: u64,
    /// instructions executed in the student's own functions
    pub ir_user: u64,
    /// library function -> calls made from user code
    pub api: HashMap<String, f64>,
    pub user_funcs: usize,
}

fn is_hex(n: &str) -> bool {
    n.starts_with("0x") && n.len() > 2 && n[2..].chars().all(|c| c.is_ascii_hexdigit())
}

fn norm_name(n: &str) -> String {
    let n = n.split("@@").next().unwrap_or(n);
    let n = match n.rfind('@') {
        Some(i) if n[i + 1..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '.') => {
            &n[..i]
        }
        _ => n,
    };
    // drop only the bracketed tag: callgrind's recursion level ('2) may follow it
    let mut n = n.to_string();
    while let Some(i) = n.find("[clone ") {
        let Some(len) = n[i..].find(']') else { break };
        n.replace_range(i..=i + len, "");
    }
    n.trim().to_string()
}

type Key = (String, String);

pub fn parse_callgrind_text(text: &str, main_suffix: &str) -> CgProfile {
    let mut p = CgProfile::default();
    let mut self_cost: HashMap<Key, u64> = HashMap::new();
    let mut edges: HashMap<Key, HashMap<Key, f64>> = HashMap::new();
    let (mut ob, mut func) = (String::new(), None::<String>);
    let (mut cob, mut cfn) = (None::<String>, String::new());
    let mut skip_next_cost = false;
    for line in text.lines() {
        let Some(c0) = line.chars().next() else { continue };
        if c0.is_ascii_digit() || "+-*".contains(c0) {
            if skip_next_cost {
                skip_next_cost = false;
                continue;
            }
            if let (Some(f), Some(cost)) = (&func, line.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok())) {
                *self_cost.entry((ob.clone(), f.clone())).or_insert(0) += cost;
            }
        } else if let Some(v) = line.strip_prefix("ob=") {
            ob = v.to_string();
        } else if let Some(v) = line.strip_prefix("fn=") {
            func = Some(norm_name(v));
            cob = None;
        } else if let Some(v) = line.strip_prefix("cob=") {
            cob = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("cfn=") {
            cfn = norm_name(v);
        } else if let Some(v) = line.strip_prefix("calls=") {
            let n: f64 = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
            if let Some(f) = &func {
                let target = (cob.take().unwrap_or_else(|| ob.clone()), cfn.clone());
                *edges.entry((ob.clone(), f.clone())).or_default().entry(target).or_insert(0.0) += n;
            }
            skip_next_cost = true;
        } else if line.starts_with("summary:") || line.starts_with("totals:") {
            if let Some(v) =
                line.split(':').nth(1).and_then(|x| x.split_whitespace().next()).and_then(|x| x.parse().ok())
            {
                p.ir_total = p.ir_total.max(v);
            }
        }
    }
    let is_main = |o: &str| o.ends_with(main_suffix);
    let mut user: HashSet<Key> = HashSet::new();
    for k in self_cost.keys().chain(edges.keys()) {
        if is_main(&k.0) && !IGNORE_USER_FN.contains(&k.1.as_str()) && !is_hex(&k.1) {
            user.insert(k.clone());
        }
    }
    p.user_funcs = user.len();
    p.ir_user = user.iter().map(|k| self_cost.get(k).copied().unwrap_or(0)).sum();
    for caller in &user {
        let Some(targets) = edges.get(caller) else { continue };
        for (t, n) in targets {
            if user.contains(t) || IGNORE_USER_FN.contains(&t.1.as_str()) {
                continue;
            }
            let stub = (t.0 == "???" || is_main(&t.0)) && is_hex(&t.1);
            if stub {
                // PLT stub -> follow to the real library symbol
                for lt in edges.get(t).into_iter().flat_map(|m| m.keys()) {
                    if !is_hex(&lt.1) {
                        *p.api.entry(lt.1.clone()).or_insert(0.0) += n;
                    }
                }
            } else if !is_main(&t.0) {
                *p.api.entry(t.1.clone()).or_insert(0.0) += n;
            }
        }
    }
    p.ok = p.ir_total > 0;
    p
}

pub fn parse_callgrind(path: &Path) -> CgProfile {
    match std::fs::read(path) {
        Ok(b) => parse_callgrind_text(&String::from_utf8_lossy(&b), "/prog"),
        Err(_) => CgProfile::default(),
    }
}

pub fn ir_similarity(a: u64, b: u64) -> f64 {
    match (a, b) {
        (0, 0) => 1.0,
        (0, _) | (_, 0) => 0.0,
        _ => a.min(b) as f64 / a.max(b) as f64,
    }
}

/// Strip template arguments and namespaces so API names fit in a column header.
pub fn short_api(name: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for c in name.chars() {
        match c {
            '<' if !out.ends_with("operator") && !out.ends_with("operator<") => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.replace("std::", "")
        .replace("__cxx11::", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(70)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_tag_is_removed_but_recursion_level_kept() {
        assert_eq!(norm_name("sort(int*) [clone .isra.0]"), "sort(int*)");
        assert_eq!(norm_name("sort(int*) [clone .isra.0]'2"), "sort(int*) '2");
        assert_eq!(norm_name("walk(int)'2"), "walk(int)'2");
        assert_eq!(norm_name("memcpy@@GLIBC_2.14"), "memcpy");
    }

    #[test]
    fn callgrind_api_calls() {
        let cg = "ob=/w/prog\nfn=main\n0 100\ncob=???\ncfn=0x0000000000001110\ncalls=5 0\n0 900\n\
ob=???\nfn=0x0000000000001110\n0 5\ncob=/usr/lib/libc.so.6\ncfn=__isoc23_scanf\ncalls=5 0\n0 800\n\
ob=/w/prog\nfn=helper(int*)\n0 40\n\ntotals: 2000\n";
        let p = parse_callgrind_text(cg, "/prog");
        assert!(p.ok);
        assert_eq!(p.ir_user, 140);
        assert_eq!(p.user_funcs, 2);
        assert_eq!(p.api.get("__isoc23_scanf"), Some(&5.0));
        assert_eq!(
            short_api("std::ostream& std::operator<< <std::char_traits<char> >(std::ostream&, char)"),
            "ostream& operator<< (ostream&, char)"
        );
    }
}
