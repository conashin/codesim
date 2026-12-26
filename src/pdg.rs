//! Simplified Program Dependence Graph (PDG), built from the clang AST.
//!
//! Nodes are simple statements and branch/loop predicates of one function.
//!  * control edges: enclosing predicate -> statement (structured nesting; break/continue/goto ignored)
//!  * data edges:    definition of a variable -> use of that variable (flow-INSENSITIVE def-use;
//!    writes/reads through a pointer `*p` / `p[i]` are tracked as the pseudo variable `*p`)
//!
//! Two programs are compared on the multiset of labelled edges (src label, edge type, dst label).
//! Reordering independent statements, renaming, and inserting unrelated dead code leave most
//! edges untouched. This is an approximation of GPLAG (Liu et al., KDD 2006): no alias analysis,
//! no reaching definitions, no sub-graph isomorphism.
use crate::ast::Tree;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct PdgFeatures {
    pub edges: HashMap<String, f64>,
    pub n_nodes: usize,
    pub n_data: usize,
    pub n_ctrl: usize,
}

#[derive(Default)]
struct PNode {
    label: String,
    defs: HashSet<String>,
    uses: HashSet<String>,
    ctrl: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Use,
    Def,
    DefUse,
}

struct Builder<'a> {
    t: &'a Tree,
    user: HashSet<&'a str>,
    nodes: Vec<PNode>,
}

const PASS_THROUGH: &[&str] = &["UnexposedExpr", "ParenExpr", "CStyleCastExpr", "MemberRefExpr", "CXXStaticCastExpr"];

impl<'a> Builder<'a> {
    fn first_var(&self, i: usize) -> Option<String> {
        let n = &self.t.nodes[i];
        if n.kind == "DeclRefExpr" && matches!(n.ref_kind.as_str(), "VarDecl" | "ParmDecl") {
            return Some(n.ref_usr.clone());
        }
        n.children.iter().find_map(|&c| self.first_var(c))
    }

    fn add(&mut self, p: usize, var: String, mode: Mode) {
        if mode != Mode::Use {
            self.nodes[p].defs.insert(var.clone());
        }
        if mode != Mode::Def {
            self.nodes[p].uses.insert(var);
        }
    }

    /// Collect defs/uses and label flags of the expression rooted at AST node `i` into PDG node `p`.
    fn eval(&mut self, i: usize, p: usize, mode: Mode, flags: &mut BTreeSet<String>) {
        let n = &self.t.nodes[i];
        let kids = n.children.clone();
        match n.kind.as_str() {
            "DeclRefExpr" => {
                if matches!(n.ref_kind.as_str(), "VarDecl" | "ParmDecl") {
                    self.add(p, n.ref_usr.clone(), mode);
                }
            }
            "VarDecl" => {
                let usr = n.usr.clone();
                self.add(p, usr, Mode::Def);
                for c in kids {
                    self.eval(c, p, Mode::Use, flags);
                }
            }
            "BinaryOperator" | "CompoundAssignOperator" => {
                let op = n.op.clone();
                let compound = n.kind == "CompoundAssignOperator";
                if matches!(op.as_str(), "+" | "-" | "*" | "/" | "%") || compound {
                    flags.insert("A".into());
                }
                if matches!(op.as_str(), "<" | ">" | "<=" | ">=" | "==" | "!=") {
                    flags.insert("C".into());
                }
                let lhs_mode = if compound {
                    Mode::DefUse
                } else if op == "=" {
                    Mode::Def
                } else {
                    Mode::Use
                };
                for (k, c) in kids.into_iter().enumerate() {
                    self.eval(c, p, if k == 0 { lhs_mode } else { Mode::Use }, flags);
                }
            }
            "UnaryOperator" if n.op == "*" => self.memory(i, p, mode, flags),
            "ArraySubscriptExpr" => self.memory(i, p, mode, flags),
            "UnaryOperator" => {
                let m = if matches!(n.op.as_str(), "++" | "--" | "&") { Mode::DefUse } else { Mode::Use };
                for c in kids {
                    self.eval(c, p, m, flags);
                }
            }
            "CallExpr" => {
                let name = n.spelling.clone();
                if !self.user.contains(n.ref_usr.as_str()) && !name.is_empty() {
                    flags.insert(format!("L:{name}"));
                } else {
                    flags.insert("U".into());
                }
                for (k, c) in kids.into_iter().enumerate() {
                    let m = match name.as_str() {
                        "operator>>" => Mode::DefUse,
                        "operator=" | "operator+=" | "operator-=" if k == 0 => Mode::Def,
                        _ => Mode::Use,
                    };
                    self.eval(c, p, m, flags);
                }
            }
            k => {
                let m = if PASS_THROUGH.contains(&k) { mode } else { Mode::Use };
                for c in kids {
                    self.eval(c, p, m, flags);
                }
            }
        }
    }

    /// `*expr` / `base[idx]`: a read or write of the memory the base pointer refers to.
    fn memory(&mut self, i: usize, p: usize, mode: Mode, flags: &mut BTreeSet<String>) {
        flags.insert("D".into());
        if let Some(base) = self.first_var(i) {
            self.add(p, format!("*{base}"), mode);
        }
        for c in self.t.nodes[i].children.clone() {
            self.eval(c, p, Mode::Use, flags);
        }
    }

    fn category(&self, i: usize) -> &'static str {
        let n = &self.t.nodes[self.t.peel(i)];
        match n.kind.as_str() {
            "DeclStmt" | "VarDecl" => "decl",
            "ReturnStmt" => "return",
            "BreakStmt" => "break",
            "ContinueStmt" => "continue",
            "GotoStmt" => "goto",
            "CompoundAssignOperator" => "assign",
            "BinaryOperator" if n.op == "=" => "assign",
            "UnaryOperator" if matches!(n.op.as_str(), "++" | "--") => "incdec",
            "CallExpr" => "call",
            _ => "expr",
        }
    }

    fn stmt(&mut self, i: usize, ctrl: Option<usize>, cat: Option<&str>) -> usize {
        let p = self.nodes.len();
        self.nodes.push(PNode { ctrl, ..Default::default() });
        let mut flags = BTreeSet::new();
        self.eval(i, p, Mode::Use, &mut flags);
        let cat = cat.map(str::to_string).unwrap_or_else(|| self.category(i).to_string());
        let fl: Vec<String> = flags.into_iter().collect();
        self.nodes[p].label = if fl.is_empty() { cat } else { format!("{cat}[{}]", fl.join(",")) };
        p
    }

    fn synthetic(&mut self, label: &str, ctrl: Option<usize>) -> usize {
        self.nodes.push(PNode { label: label.into(), ctrl, ..Default::default() });
        self.nodes.len() - 1
    }

    fn walk(&mut self, i: usize, ctrl: Option<usize>) {
        let n = &self.t.nodes[i];
        let kids = n.children.clone();
        match n.kind.as_str() {
            "CompoundStmt" => kids.into_iter().for_each(|c| self.walk(c, ctrl)),
            "NullStmt" | "LabelStmt" if kids.is_empty() => {}
            "LabelStmt" | "CaseStmt" | "DefaultStmt" => {
                if let Some(&last) = kids.last() {
                    self.walk(last, ctrl);
                }
            }
            "IfStmt" if !kids.is_empty() => {
                let p = self.stmt(kids[0], ctrl, Some("pred:if"));
                kids[1..].iter().for_each(|&c| self.walk(c, Some(p)));
            }
            "WhileStmt" | "SwitchStmt" if !kids.is_empty() => {
                let cat = if n.kind == "WhileStmt" { "pred:loop" } else { "pred:switch" };
                let p = self.stmt(kids[0], ctrl, Some(cat));
                kids[1..].iter().for_each(|&c| self.walk(c, Some(p)));
            }
            "DoStmt" if kids.len() >= 2 => {
                let p = self.stmt(*kids.last().unwrap(), ctrl, Some("pred:loop"));
                kids[..kids.len() - 1].iter().for_each(|&c| self.walk(c, Some(p)));
            }
            "ForStmt" | "CXXForRangeStmt" if !kids.is_empty() => {
                // libclang omits absent init/cond/inc parts, so classify the non-body children by shape
                let (body, head) = kids.split_last().unwrap();
                let mut pred = None;
                let mut later = Vec::new();
                for (k, &c) in head.iter().enumerate() {
                    let cat = self.category(c);
                    if k == 0 && matches!(cat, "decl" | "assign") && n.kind == "ForStmt" {
                        self.stmt(c, ctrl, None); // init runs once, outside the loop
                    } else if pred.is_none() && !matches!(cat, "assign" | "incdec") {
                        pred = Some(self.stmt(c, ctrl, Some("pred:loop")));
                    } else {
                        later.push(c);
                    }
                }
                let p = pred.unwrap_or_else(|| self.synthetic("pred:loop", ctrl));
                later.into_iter().for_each(|c| {
                    self.stmt(c, Some(p), None);
                });
                self.walk(*body, Some(p));
            }
            _ => {
                self.stmt(i, ctrl, None);
            }
        }
    }
}

pub fn features(tree: &Tree) -> PdgFeatures {
    let mut out = PdgFeatures::default();
    for func in tree.functions() {
        let mut b = Builder { t: tree, user: tree.user_func_usrs(), nodes: Vec::new() };
        for &c in &tree.nodes[func].children {
            if tree.nodes[c].kind == "CompoundStmt" {
                b.walk(c, None);
            }
        }
        let nodes = b.nodes;
        out.n_nodes += nodes.len();
        let mut defs_of: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, n) in nodes.iter().enumerate() {
            for v in &n.defs {
                defs_of.entry(v.as_str()).or_default().push(i);
            }
        }
        for (i, n) in nodes.iter().enumerate() {
            *out.edges.entry(format!("N|{}", n.label)).or_insert(0.0) += 1.0;
            if let Some(c) = n.ctrl {
                *out.edges.entry(format!("{}|c|{}", nodes[c].label, n.label)).or_insert(0.0) += 1.0;
                out.n_ctrl += 1;
            }
            let srcs: BTreeSet<usize> = n
                .uses
                .iter()
                .flat_map(|v| defs_of.get(v.as_str()).into_iter().flatten().copied())
                .filter(|&d| d != i)
                .collect();
            for d in srcs {
                *out.edges.entry(format!("{}|d|{}", nodes[d].label, n.label)).or_insert(0.0) += 1.0;
                out.n_data += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::samples::*;
    use crate::ast::snippet;
    use crate::util::weighted_jaccard;

    fn of(src: &str) -> Option<PdgFeatures> {
        let mut out = None;
        snippet(src, |tree, _| out = Some(features(tree)));
        out
    }

    fn similarity(a: &str, b: &str) -> Option<f64> {
        Some(weighted_jaccard(&of(a)?.edges, &of(b)?.edges))
    }

    #[test]
    fn reordering_independent_statements_keeps_the_score_high() {
        let Some(s) = similarity(SUM_PRODUCT, REORDERED) else { return };
        assert!(s > 0.99, "{s}");
    }

    #[test]
    fn renaming_is_invisible() {
        let Some(s) = similarity(SUM_PRODUCT, RENAMED) else { return };
        assert_eq!(s, 1.0);
    }

    #[test]
    fn unrelated_dead_code_costs_little() {
        let padded = SUM_PRODUCT.replace("    int sum = 0;", "    int unused = 42;\n    unused++;\n    int sum = 0;");
        let Some(s) = similarity(SUM_PRODUCT, &padded) else { return };
        assert!(s > 0.75 && s < 1.0, "{s}");
    }

    #[test]
    fn unrelated_programs_score_low() {
        let Some(s) = similarity(SUM_PRODUCT, UNRELATED) else { return };
        assert!(s < 0.4, "{s}");
    }

    #[test]
    fn edges_follow_data_and_control_dependence() {
        let Some(dependent) = of("void f(int a) { int x = a; int y = x; if (y) a = 0; }") else { return };
        let Some(independent) = of("void f(int a) { int x = 1; int y = 2; a = 0; }") else { return };
        // x -> y and y -> predicate
        assert!(dependent.n_data >= 2, "{}", dependent.n_data);
        assert_eq!(independent.n_data, 0);
        assert_eq!((dependent.n_ctrl, independent.n_ctrl), (1, 0));
    }
}
