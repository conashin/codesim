//! `--json` summary. Objects are keyed by submission name and rule id so CI can assert with `jq`.
use crate::engine::{Analysis, PairResult, SubResult, DYN_W, STATIC_W, T_HIGH, T_MID, T_SW_HIGH, T_SW_REVIEW, T_Z};
use crate::engine::{W_DYNAMIC, W_STATIC};
use crate::util::{count_map, truncate};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

fn weights(w: &[(&str, f64)]) -> Value {
    Value::Object(w.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
}

fn submission(a: &Analysis, s: &SubResult) -> Value {
    let name = &s.sub.name;
    let (mut errors, mut warnings) = (0, 0);
    let mut rules = Map::new();
    for r in a.rule_results.iter().filter(|r| &r.sub == name) {
        let severity = a.rules.iter().find(|x| x.id == r.rule_id).map_or("error", |x| x.severity.as_str());
        if r.status == "違規" {
            if severity == "error" {
                errors += 1;
            } else {
                warnings += 1;
            }
        }
        let hits: Vec<Value> = r.hits.iter().take(20).map(|h| json!({"loc": h.loc, "text": h.text})).collect();
        rules.insert(
            r.rule_id.clone(),
            json!({"status": r.status, "severity": severity, "count": r.count, "hits": hits, "note": r.note}),
        );
    }
    let lint = s.diags.as_ref().map(|d| count_map(d.iter().map(|d| d.check.clone())));
    let blocked: usize = a.runs.iter().filter(|r| &r.sub == name).map(|r| r.blocked.len()).sum();
    let blocked_syscalls: BTreeSet<&str> =
        a.runs.iter().filter(|r| &r.sub == name).flat_map(|r| &r.blocked).map(|e| e.name.as_str()).collect();
    let tests: Map<String, Value> = a
        .runs
        .iter()
        .filter(|r| &r.sub == name)
        .map(|r| {
            let v = json!({
                "status": r.status, "signal": r.signal, "exit_code": r.exit_code, "syscalls": r.core_count,
                "cut_mode": r.cut_mode, "blocked": r.blocked.len(), "top": r.top_tokens,
            });
            (r.test.clone(), v)
        })
        .collect();
    let callgrind = s
        .behaviour
        .cg
        .as_ref()
        .map(|c| json!({"ok": c.ok, "ir_total": c.ir_total, "ir_user": c.ir_user, "api_functions": c.api.len()}));
    json!({
        "tests": tests,
        "callgrind": callgrind,
        "lang": s.sub.lang.name(),
        "build_ok": s.build_ok,
        "build_log": if s.build_ok { String::new() } else { truncate(&s.build_log, 2000) },
        "error_violations": errors,
        "warning_violations": warnings,
        "rules": rules,
        "lint": lint,
        "lint_total": s.diags.as_ref().map(Vec::len),
        "ast_nodes": s.ast.as_ref().map(|x| x.n_nodes),
        "ast_funcs": s.ast.as_ref().map(|x| x.n_funcs),
        "ast_errors": s.ast_errors.iter().take(5).collect::<Vec<_>>(),
        "pdg_nodes": s.pdg.as_ref().map(|x| x.n_nodes),
        "pdg_data_edges": s.pdg.as_ref().map(|x| x.n_data),
        "pdg_ctrl_edges": s.pdg.as_ref().map(|x| x.n_ctrl),
        "opcodes": s.opcode_count,
        "tokens": s.profile.toks.len(),
        "common_tokens": s.profile.n_common(),
        "blocked": blocked,
        "blocked_syscalls": blocked_syscalls,
    })
}

fn pair(p: &PairResult) -> Value {
    let regions: Vec<Value> =
        p.regions.iter().map(|(a, b, k)| json!({"a_lines": [a.0, a.1], "b_lines": [b.0, b.1], "tokens": k})).collect();
    json!({
        "a": p.a,
        "b": p.b,
        "static": p.static_score,
        "behaviour": p.dynamic_score,
        "overall": p.overall,
        "static_z": p.static_z,
        "verdict": p.verdict.label(),
        "static_metrics": p.stat,
        "behaviour_metrics": p.dynamic,
        "winnow_contain": p.winnow_contain,
        "shared_wrong": p.shared_wrong,
        "rare_literals": p.rare_literals,
        "rare_lint": p.rare_lint,
        "regions": regions,
        "notes": p.notes,
    })
}

pub fn to_json(a: &Analysis) -> Value {
    let sb = &a.sandbox;
    let blocked_total: usize = a.runs.iter().map(|r| r.blocked.len()).sum();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "static_only": a.static_only,
        "elapsed_sec": a.elapsed_sec,
        "sandbox": {
            "strace": sb.strace, "namespaces": sb.namespaces, "mount_ns": sb.mount_ns, "pid_ns": sb.pid_ns,
            "privdrop": sb.privdrop, "valgrind": sb.valgrind, "jobs": sb.jobs, "run_jobs": sb.run_jobs,
            "notes": sb.notes,
        },
        "base": a.base.as_ref().map(|b| json!({
            "lang": b.lang.name(), "tokens": b.profile.toks.len(), "asm": b.opcode_grams.is_some(),
            "ast": b.trees.is_some(), "note": b.note,
        })),
        "libclang": a.libclang.as_ref().err().map_or("ok", String::as_str),
        "lint_tools": a.lint_tools,
        "weights": {
            "static": weights(STATIC_W), "behaviour": weights(DYN_W),
            "overall": {"static": W_STATIC, "behaviour": W_DYNAMIC},
        },
        "thresholds": {
            "high": T_HIGH, "mid": T_MID, "sw_high": T_SW_HIGH, "sw_review": T_SW_REVIEW, "z": T_Z,
        },
        "tests": a.tests.iter().map(|t| &t.name).collect::<Vec<_>>(),
        "mutants": a.mutants.iter().map(|t| &t.name).collect::<Vec<_>>(),
        "profile_test": a.profile_test,
        "runs": a.runs.len(),
        "sandbox_blocked_total": blocked_total,
        "submissions": Value::Object(a.subs.iter().map(|s| (s.sub.name.clone(), submission(a, s))).collect()),
        "pairs": a.pairs.iter().map(pair).collect::<Vec<_>>(),
    })
}
