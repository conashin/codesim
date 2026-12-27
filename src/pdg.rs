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
use crate::util::fnv;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct PdgFeatures {
    /// by `edge`: the labels themselves would be kept once per edge, for every submission
    pub edges: HashMap<u64, f64>,
    pub n_nodes: usize,
    pub n_data: usize,
    pub n_ctrl: usize,
    /// the data edges could not be counted within the budgets; the figures here are incomplete
    pub over_budget: bool,
}

/// Key of a node (`["N", label]`) or of an edge (`[from, kind, to]`).
fn edge(parts: &[&str]) -> u64 {
    fnv(parts)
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
    user: &'a HashSet<&'a str>,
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

/// Label pairs looked at while counting data edges, and distinct pairs kept, over one submission.
/// Both grow with the square of the input only when labels or sets of variables are all different.
const WORK_BUDGET: u64 = 50_000_000;
const PAIR_BUDGET: usize = 2_000_000;

/// The statements of one function that define the same set of variables: label -> how many.
type Definers = HashMap<u32, u64>;

fn sorted(set: &HashSet<String>) -> Vec<&str> {
    let mut v: Vec<&str> = set.iter().map(String::as_str).collect();
    v.sort_unstable();
    v
}

/// Add the data edges of one function to `pairs`: (label of the definition, label of the use) ->
/// number of statement pairs. Statements alike in what they define, or in what they use and how they
/// are labelled, are counted together, so the cost does not grow with the number of pairs.
/// Returns false when a budget ran out.
fn data_edges(nodes: &[PNode], label: &[u32], pairs: &mut HashMap<(u32, u32), u64>, work: &mut u64) -> bool {
    let mut group_of: HashMap<Vec<&str>, usize> = HashMap::new();
    let mut groups: Vec<Definers> = Vec::new();
    // variable -> the groups whose statements define it
    let mut defined_by: HashMap<&str, Vec<usize>> = HashMap::new();
    // (variables used, label) -> (statements, how many of them define one of those variables)
    let mut users: HashMap<(Vec<&str>, u32), (u64, u64)> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        if !n.defs.is_empty() {
            let g = *group_of.entry(sorted(&n.defs)).or_insert_with_key(|vars| {
                for &v in vars {
                    defined_by.entry(v).or_default().push(groups.len());
                }
                groups.push(Definers::new());
                groups.len() - 1
            });
            *groups[g].entry(label[i]).or_insert(0) += 1;
        }
        if !n.uses.is_empty() {
            let class = users.entry((sorted(&n.uses), label[i])).or_default();
            class.0 += 1;
            class.1 += u64::from(!n.uses.is_disjoint(&n.defs));
        }
    }
    for ((uses, to), (count, own)) in users {
        let mut sources: Vec<usize> = Vec::new();
        for v in &uses {
            let defining = defined_by.get(v).map_or(&[][..], Vec::as_slice);
            *work += defining.len() as u64;
            if *work > WORK_BUDGET {
                return false;
            }
            sources.extend(defining);
        }
        sources.sort_unstable();
        sources.dedup();
        for g in sources {
            *work += groups[g].len() as u64;
            if *work > WORK_BUDGET {
                return false;
            }
            for (&from, &defs) in &groups[g] {
                *pairs.entry((from, to)).or_insert(0) += defs * count;
            }
            if pairs.len() > PAIR_BUDGET {
                return false;
            }
        }
        // a statement is not its own source; those that define what they use are in one of the groups
        if own > 0 {
            if let Some(n) = pairs.get_mut(&(to, to)) {
                *n -= own;
            }
        }
    }
    true
}

pub fn features(tree: &Tree) -> PdgFeatures {
    let mut out = PdgFeatures::default();
    let user = tree.user_func_usrs();
    let mut ids: HashMap<String, u32> = HashMap::new();
    let mut pairs: HashMap<(u32, u32), u64> = HashMap::new();
    let mut work = 0;
    for func in tree.functions() {
        let mut b = Builder { t: tree, user: &user, nodes: Vec::new() };
        for &c in &tree.nodes[func].children {
            if tree.nodes[c].kind == "CompoundStmt" {
                b.walk(c, None);
            }
        }
        let nodes = b.nodes;
        out.n_nodes += nodes.len();
        for n in &nodes {
            *out.edges.entry(edge(&["N", &n.label])).or_insert(0.0) += 1.0;
            if let Some(c) = n.ctrl {
                *out.edges.entry(edge(&[&nodes[c].label, "c", &n.label])).or_insert(0.0) += 1.0;
                out.n_ctrl += 1;
            }
        }
        let label: Vec<u32> = nodes
            .iter()
            .map(|n| {
                let next = ids.len() as u32;
                *ids.entry(n.label.clone()).or_insert(next)
            })
            .collect();
        if !data_edges(&nodes, &label, &mut pairs, &mut work) {
            out.over_budget = true;
            return out;
        }
    }
    let mut names = vec![""; ids.len()];
    for (name, &i) in &ids {
        names[i as usize] = name;
    }
    for ((from, to), n) in pairs {
        if n > 0 {
            *out.edges.entry(edge(&[names[from as usize], "d", names[to as usize]])).or_insert(0.0) += n as f64;
            out.n_data += n as usize;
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

    use crate::ast::Node;

    /// A tree built by hand, so that these tests need no libclang.
    #[derive(Default)]
    struct Hand(Tree);

    impl Hand {
        fn node(&mut self, parent: Option<usize>, kind: &str, fill: impl FnOnce(&mut Node)) -> usize {
            let mut n = Node { kind: kind.into(), ..Default::default() };
            fill(&mut n);
            let i = self.0.nodes.len();
            self.0.nodes.push(n);
            match parent {
                Some(p) => self.0.nodes[p].children.push(i),
                None => self.0.roots.push(i),
            }
            i
        }

        /// the body of a new function
        fn function(&mut self, name: &str) -> usize {
            let f = self.node(None, "FunctionDecl", |n| {
                n.is_def = true;
                n.usr = name.into();
            });
            self.node(Some(f), "CompoundStmt", |_| {})
        }

        fn var(&mut self, parent: usize, name: &str) {
            self.node(Some(parent), "DeclRefExpr", |n| {
                n.ref_kind = "VarDecl".into();
                n.ref_usr = name.into();
            });
        }

        /// `target op source;`
        fn assign(&mut self, parent: usize, op: &str, target: &str, source: &str) -> usize {
            let kind = if op == "=" { "BinaryOperator" } else { "CompoundAssignOperator" };
            let s = self.node(Some(parent), kind, |n| n.op = op.into());
            self.var(s, target);
            self.var(s, source);
            s
        }
    }

    #[test]
    fn many_statements_on_one_variable_stay_fast() {
        const N: usize = 40_000;
        let f = crate::util::within(60, || {
            let mut h = Hand::default();
            let body = h.function("f");
            for _ in 0..N {
                h.assign(body, "+=", "x", "one");
            }
            features(&h.0)
        });
        assert_eq!((f.n_nodes, f.n_data), (N, N * (N - 1)));
        assert_eq!(f.edges[&edge(&["assign[A]", "d", "assign[A]"])], (N * (N - 1)) as f64);
    }

    #[test]
    fn many_functions_stay_fast() {
        const N: usize = 30_000;
        let f = crate::util::within(60, || {
            let mut h = Hand::default();
            for k in 0..N {
                let body = h.function(&format!("f{k}"));
                h.assign(body, "=", "x", "y");
            }
            features(&h.0)
        });
        assert_eq!((f.n_nodes, f.n_data), (N, 0));
        assert_eq!(f.edges[&edge(&["N", "assign"])], N as f64);
    }

    /// The edges counted one pair of statements at a time, which `features` has to agree with.
    fn features_naive(tree: &Tree) -> PdgFeatures {
        let mut out = PdgFeatures::default();
        for func in tree.functions() {
            let user = tree.user_func_usrs();
            let mut b = Builder { t: tree, user: &user, nodes: Vec::new() };
            for &c in &tree.nodes[func].children {
                if tree.nodes[c].kind == "CompoundStmt" {
                    b.walk(c, None);
                }
            }
            let nodes = b.nodes;
            out.n_nodes += nodes.len();
            for (i, n) in nodes.iter().enumerate() {
                *out.edges.entry(edge(&["N", &n.label])).or_insert(0.0) += 1.0;
                if let Some(c) = n.ctrl {
                    *out.edges.entry(edge(&[&nodes[c].label, "c", &n.label])).or_insert(0.0) += 1.0;
                    out.n_ctrl += 1;
                }
                for (d, src) in nodes.iter().enumerate() {
                    if d != i && n.uses.iter().any(|v| src.defs.contains(v)) {
                        *out.edges.entry(edge(&[&src.label, "d", &n.label])).or_insert(0.0) += 1.0;
                        out.n_data += 1;
                    }
                }
            }
        }
        out
    }

    #[test]
    fn over_budget_is_said_rather_than_computed() {
        // `x += y1 + (y1 = x)`: every statement defines and uses its own set of variables that includes `x`
        let mut h = Hand::default();
        let body = h.function("f");
        for k in 0..20_000 {
            let y = format!("y{k}");
            let outer = h.assign(body, "+=", "x", &y);
            h.assign(outer, "=", &y, "x");
        }
        let f = crate::util::within(300, move || features(&h.0));
        assert!(f.over_budget);
    }

    #[test]
    fn edges_agree_with_the_pairwise_count() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        const VARS: &[&str] = &["a", "b", "c", "d"];
        for round in 0..2000 {
            let mut h = Hand::default();
            for k in 0..1 + next(3) {
                let mut blocks = vec![h.function(&format!("f{k}"))];
                for _ in 0..next(14) {
                    let parent = blocks[next(blocks.len())];
                    match next(5) {
                        0 => {
                            let p = h.node(Some(parent), "IfStmt", |_| {});
                            h.var(p, VARS[next(4)]);
                            blocks.push(h.node(Some(p), "CompoundStmt", |_| {}));
                        }
                        // `v = w = x` and `v += w += x` define several variables at once
                        1 => {
                            let outer = h.assign(parent, ["=", "+="][next(2)], VARS[next(4)], VARS[next(4)]);
                            h.assign(outer, ["=", "+="][next(2)], VARS[next(4)], VARS[next(4)]);
                        }
                        2 => h.var(parent, VARS[next(4)]),
                        _ => {
                            h.assign(parent, ["=", "+=", "*"][next(3)], VARS[next(4)], VARS[next(4)]);
                        }
                    }
                }
            }
            let (got, want) = (features(&h.0), features_naive(&h.0));
            assert_eq!(got.edges, want.edges, "round {round}");
            assert_eq!((got.n_nodes, got.n_data, got.n_ctrl), (want.n_nodes, want.n_data, want.n_ctrl));
        }
    }
}
