//! libclang front end: parse C/C++ (C++11) into a plain Rust tree, then derive AST similarity features.
//!
//! libclang is loaded at run time (dlopen), so the binary still starts when it is missing; AST
//! rules, AST similarity and the PDG are then reported as "無法分析".
//! Only the sandboxed worker (`astworker`) calls `parse` on submissions.
use crate::lang::Lang;
use crate::util::fnv;
use clang_sys::*;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_uint};
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Node {
    /// clang kind spelling, e.g. `ArraySubscriptExpr`, `UnaryOperator`, `CallExpr`
    pub kind: String,
    pub spelling: String,
    /// operator spelling for Unary/Binary/CompoundAssign operators
    pub op: String,
    pub line: u32,
    pub col: u32,
    pub file: String,
    pub children: Vec<usize>,
    pub usr: String,
    pub ref_usr: String,
    pub ref_kind: String,
    pub is_def: bool,
    /// an inline definition with C linkage need not emit its symbol (`gnu_inline`, C99 `inline`),
    /// so a call to that name can still reach libc
    pub inline_c_def: bool,
    /// name of a `CallExpr` whose callee depends on a template parameter (`spelling` is empty then)
    pub callee: String,
    /// `CallExpr` and `OverloadedDeclRef`: the functions that may be meant, each as the USRs of the
    /// declaration and of the templates it was instantiated from
    pub targets: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub roots: Vec<usize>,
    pub errors: Vec<String>,
    /// libclang may have left out or misread code of the submission
    #[serde(default)]
    pub incomplete: bool,
}

/// Load libclang for the current thread. All AST work must happen on the thread that called this.
pub fn init() -> Result<(), String> {
    if is_loaded() {
        return Ok(());
    }
    load()
}

fn cx(s: CXString) -> String {
    // SAFETY: `s` is a valid CXString returned by libclang and is disposed exactly once here.
    unsafe {
        let p = clang_getCString(s);
        let out = if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() };
        clang_disposeString(s);
        out
    }
}

/// System include directories of the GNU toolchain, so libclang sees the same headers as g++.
pub fn system_includes(lang: Lang) -> Vec<String> {
    let (cc, std, x) = if lang == Lang::C { ("gcc", "c11", "c") } else { ("g++", "c++11", "c++") };
    let out = Command::new(cc).args([&format!("-std={std}"), "-E", "-x", x, "-", "-v"]).stdin(Stdio::null()).output();
    let Ok(out) = out else { return vec![] };
    let err = String::from_utf8_lossy(&out.stderr);
    let mut dirs = Vec::new();
    let mut on = false;
    for l in err.lines() {
        if l.starts_with("#include <...>") {
            on = true;
        } else if l.starts_with("End of search list") {
            break;
        } else if on {
            dirs.push(l.trim().to_string());
        }
    }
    dirs
}

struct Ctx<'a> {
    tree: &'a mut Tree,
    parent: Option<usize>,
    own: &'a HashSet<String>,
    file_cache: HashMap<String, Option<String>>,
    tu: CXTranslationUnit,
    lhs_tokens: HashMap<usize, usize>,
    tokens: Tokens,
}

/// What `clang_tokenize` may still read for single ranges, and the files already lexed whole.
struct Tokens {
    budget: u64,
    /// by `CXFile`
    lexed: HashMap<usize, Lexed>,
}

/// Source `clang_tokenize` reads for one translation unit before operators are looked up in one
/// lexing of each file instead: far above what a real program needs.
const TOKEN_BUDGET: u64 = 64 << 20;

/// The tokens of one file in order, with the offset each starts at.
#[derive(Default)]
struct Lexed {
    starts: Vec<c_uint>,
    spellings: Vec<String>,
}

const UNARY_PREFIX: &[&str] = &["*", "&", "++", "--", "-", "!", "~", "+"];

// SAFETY contract: `cursor` must be a non-null cursor of a live translation unit.
unsafe fn usrs(mut cursor: CXCursor) -> Vec<String> {
    let mut out = vec![cx(clang_getCursorUSR(cursor))];
    // a member template of a class template is two steps away from its definition
    for _ in 0..8 {
        cursor = clang_getSpecializedCursorTemplate(cursor);
        if clang_Cursor_isNull(cursor) != 0 {
            break;
        }
        out.push(cx(clang_getCursorUSR(cursor)));
    }
    out
}

// SAFETY contract: `tu` must be a live translation unit and `range` must belong to it.
/// The tokens of `range`, and how much source `clang_tokenize` went through to find them.
unsafe fn lex(tu: CXTranslationUnit, range: CXSourceRange) -> (Lexed, u64) {
    let mut toks: *mut CXToken = ptr::null_mut();
    let mut n: c_uint = 0;
    clang_tokenize(tu, range, &mut toks, &mut n);
    let mut out = Lexed::default();
    for i in 0..n as usize {
        let mut start = 0;
        let at = clang_getTokenLocation(tu, *toks.add(i));
        clang_getSpellingLocation(at, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut start);
        out.starts.push(start);
        out.spellings.push(cx(clang_getTokenSpelling(tu, *toks.add(i))));
    }
    if !toks.is_null() {
        clang_disposeTokens(tu, toks, n);
    }
    let read = match (out.starts.first(), out.starts.last()) {
        (Some(&first), Some(&last)) => u64::from(last.saturating_sub(first)) + 1,
        _ => 1,
    };
    (out, read)
}

// SAFETY contract: as for `lex`.
/// The tokens of `range`, as `clang_tokenize` gives them. That reads everything in the range, so asking
/// for every operator of a long expression costs its length times their number. Once the budget is
/// spent each file is lexed once and the range is looked up in it, which differs only where macros
/// are involved.
unsafe fn tokens(tu: CXTranslationUnit, from: &mut Tokens, range: CXSourceRange) -> Cow<'_, [String]> {
    if from.budget > 0 {
        let (found, read) = lex(tu, range);
        from.budget = from.budget.saturating_sub(read);
        return Cow::Owned(found.spellings);
    }
    let spelled = |at| {
        let mut file: CXFile = ptr::null_mut();
        let mut offset = 0;
        clang_getSpellingLocation(at, &mut file, ptr::null_mut(), ptr::null_mut(), &mut offset);
        (file, offset)
    };
    let (file, begin) = spelled(clang_getRangeStart(range));
    let (end_file, end) = spelled(clang_getRangeEnd(range));
    if file.is_null() || file != end_file || end <= begin {
        return Cow::Borrowed(&[]);
    }
    let all = from.lexed.entry(file as usize).or_insert_with(|| {
        let mut size = 0;
        if clang_getFileContents(tu, file, &mut size).is_null() {
            return Lexed::default();
        }
        let last = clang_getLocationForOffset(tu, file, size as c_uint);
        lex(tu, clang_getRange(clang_getLocationForOffset(tu, file, 0), last)).0
    });
    let first = all.starts.partition_point(|&s| s < begin);
    let last = all.starts.partition_point(|&s| s < end);
    Cow::Borrowed(&all.spellings[first..last])
}

// SAFETY contract: `file` is a non-null handle from the live translation unit.
/// The canonical name of `file`, if it is one of the submission's.
unsafe fn own_file(ctx: &mut Ctx, file: CXFile) -> Option<String> {
    let own = ctx.own;
    ctx.file_cache
        .entry(cx(clang_getFileName(file)))
        .or_insert_with_key(|f| {
            let c = std::fs::canonicalize(f).ok()?.to_string_lossy().into_owned();
            own.contains(&c).then_some(c)
        })
        .clone()
}

// SAFETY contract: `def` is a macro definition of the live translation unit `tu`.
/// Whether a macro stands for keywords and literals only, as in `#define int long long`.
unsafe fn only_words(tu: CXTranslationUnit, def: CXCursor) -> bool {
    let mut toks: *mut CXToken = ptr::null_mut();
    let mut n = 0;
    clang_tokenize(tu, clang_getCursorExtent(def), &mut toks, &mut n);
    // the first token is the name
    let words = (1..n).all(|i| {
        let kind = clang_getTokenKind(*toks.add(i as usize));
        kind == CXToken_Keyword || kind == CXToken_Literal
    });
    clang_disposeTokens(tu, toks, n);
    words
}

extern "C" fn visit(cursor: CXCursor, _parent: CXCursor, data: CXClientData) -> CXChildVisitResult {
    // SAFETY: `data` is the `&mut Ctx` passed to clang_visitChildren below and outlives the traversal;
    // all cursors come from the live translation unit in `ctx.tu`.
    unsafe {
        let ctx = &mut *(data as *mut Ctx);
        let loc = clang_getCursorLocation(cursor);
        let mut file: CXFile = ptr::null_mut();
        let (mut line, mut col) = (0, 0);
        // expansion location: code produced by a macro is attributed to where the macro is used
        clang_getExpansionLocation(loc, &mut file, &mut line, &mut col, ptr::null_mut());
        if file.is_null() {
            return CXChildVisit_Continue;
        }
        let own = own_file(ctx, file);
        // macro records are no part of the tree
        if clang_isPreprocessing(clang_getCursorKind(cursor)) != 0 {
            if own.is_none() && clang_getCursorKind(cursor) == CXCursor_MacroExpansion {
                // what the submission's macro puts into another file is skipped below without being seen
                let def = clang_getCursorReferenced(cursor);
                let mut at: CXFile = ptr::null_mut();
                let loc = clang_getCursorLocation(def);
                clang_getExpansionLocation(loc, &mut at, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                ctx.tree.incomplete |= !at.is_null() && own_file(ctx, at).is_some() && !only_words(ctx.tu, def);
            }
            return CXChildVisit_Continue;
        }
        let Some(file) = own else { return CXChildVisit_Continue };

        let kind = cx(clang_getCursorKindSpelling(clang_getCursorKind(cursor)));
        let mut node =
            Node { kind, spelling: cx(clang_getCursorSpelling(cursor)), line, col, file, ..Default::default() };
        node.is_def = clang_isCursorDefinition(cursor) != 0;
        if node.is_def && node.kind == "FunctionDecl" {
            node.inline_c_def = clang_Cursor_isFunctionInlined(cursor) != 0
                && clang_getCursorLinkage(cursor) == CXLinkage_External
                && cx(clang_Cursor_getMangling(cursor)) == node.spelling;
        }
        if clang_isDeclaration(clang_getCursorKind(cursor)) != 0 {
            node.usr = cx(clang_getCursorUSR(cursor));
        }
        if matches!(node.kind.as_str(), "DeclRefExpr" | "CallExpr" | "MemberRefExpr") {
            let r = clang_getCursorReferenced(cursor);
            if clang_Cursor_isNull(r) == 0 {
                node.ref_usr = cx(clang_getCursorUSR(r));
                node.ref_kind = cx(clang_getCursorKindSpelling(clang_getCursorKind(r)));
                if node.kind == "CallExpr" {
                    node.targets = vec![usrs(r)];
                }
            }
        }
        if node.kind == "OverloadedDeclRef" {
            node.targets =
                (0..clang_getNumOverloadedDecls(cursor)).map(|i| usrs(clang_getOverloadedDecl(cursor, i))).collect();
        }
        let is_binop = matches!(node.kind.as_str(), "BinaryOperator" | "CompoundAssignOperator");
        let is_unop = node.kind == "UnaryOperator";
        let idx = ctx.tree.nodes.len();
        ctx.tree.nodes.push(node);
        match ctx.parent {
            Some(p) => {
                if ctx.tree.nodes[p].children.is_empty()
                    && matches!(ctx.tree.nodes[p].kind.as_str(), "BinaryOperator" | "CompoundAssignOperator")
                {
                    let lhs = tokens(ctx.tu, &mut ctx.tokens, clang_getCursorExtent(cursor)).len();
                    ctx.lhs_tokens.insert(p, lhs);
                }
                ctx.tree.nodes[p].children.push(idx);
            }
            None => ctx.tree.roots.push(idx),
        }
        let saved = ctx.parent;
        ctx.parent = Some(idx);
        clang_visitChildren(cursor, visit, data);
        ctx.parent = saved;
        ctx.tree.name_dependent_call(idx);

        if is_binop || is_unop {
            let toks = tokens(ctx.tu, &mut ctx.tokens, clang_getCursorExtent(cursor));
            let op = if is_unop {
                match (toks.first(), toks.last()) {
                    (Some(f), _) if UNARY_PREFIX.contains(&f.as_str()) => f.clone(),
                    (_, Some(l)) => l.clone(),
                    _ => "?".into(),
                }
            } else {
                ctx.lhs_tokens.get(&idx).and_then(|n| toks.get(*n)).cloned().unwrap_or_else(|| "?".into())
            };
            ctx.tree.nodes[idx].op = op;
        }
        CXChildVisit_Continue
    }
}

/// Error messages kept (clang's own limit is lifted so that the parse goes on).
const MAX_ERRORS: usize = 20;

/// libclang is stricter than GCC by default. These lift its lower limits and turn errors for code that
/// GCC only warns about back into warnings.
fn lenient_args(lang: Lang) -> &'static [&'static str] {
    if lang == Lang::C {
        &[
            "-fbracket-depth=2048",
            "-ferror-limit=0",
            "-Wno-error=implicit-function-declaration",
            "-Wno-error=implicit-int",
            "-Wno-error=int-conversion",
            "-Wno-error=incompatible-function-pointer-types",
            "-Wno-error=return-type",
        ]
    } else {
        &["-fbracket-depth=2048", "-ferror-limit=0", "-Wno-c++11-narrowing"]
    }
}

/// Parse `sources`; only cursors located in `own_files` (sources + the submission's headers) are kept.
pub fn parse(sources: &[&Path], own_files: &[&Path], lang: Lang, sys_inc: &[String]) -> Tree {
    let mut tree = Tree::default();
    let own: HashSet<String> = own_files
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let mut args: Vec<String> = if lang == Lang::C {
        vec!["-x".into(), "c".into(), "-std=c11".into()]
    } else {
        vec!["-x".into(), "c++".into(), "-std=c++11".into()]
    };
    args.extend(lenient_args(lang).iter().map(|a| a.to_string()));
    args.extend(sys_inc.iter().map(|d| format!("-isystem{d}")));
    // SAFETY: plain libclang C API usage; every index / translation unit created here is disposed
    // before returning, and all pointers passed in outlive the calls that use them.
    unsafe {
        let index = clang_createIndex(0, 0);
        // No `-I`: the g++ build has none, and `<...>` would find the submission's files before the
        // system's. `"..."` is looked up next to the including file either way.
        let cargs: Vec<CString> = args.iter().filter_map(|s| CString::new(s.as_str()).ok()).collect();
        let cptrs: Vec<*const c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
        for src in sources {
            let Ok(cpath) = CString::new(src.to_string_lossy().as_bytes()) else {
                tree.incomplete = true;
                continue;
            };
            let tu = clang_parseTranslationUnit(
                index,
                cpath.as_ptr(),
                cptrs.as_ptr(),
                cptrs.len() as i32,
                ptr::null_mut(),
                0,
                CXTranslationUnit_DetailedPreprocessingRecord,
            );
            if tu.is_null() {
                tree.errors.push(format!("無法解析 {}", src.display()));
                tree.incomplete = true;
                continue;
            }
            // A message about any other file could quote content that the submission pulled in with
            // #include into the report, so only its own diagnostics are kept verbatim.
            let mut outside = 0usize;
            for i in 0..clang_getNumDiagnostics(tu) {
                let d = clang_getDiagnostic(tu, i);
                let severity = clang_getDiagnosticSeverity(d);
                if severity >= CXDiagnostic_Error {
                    let mut file: CXFile = ptr::null_mut();
                    let loc = clang_getDiagnosticLocation(d);
                    clang_getExpansionLocation(loc, &mut file, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                    let foreign = !file.is_null()
                        && !std::fs::canonicalize(cx(clang_getFileName(file)))
                            .is_ok_and(|c| own.contains(c.to_string_lossy().as_ref()));
                    // Errors confined to system headers leave the submission's code whole (clang
                    // rejects parts of GCC's intrinsics headers); a fatal one ends the parse.
                    // `int a[n] = {0};` is an error to clang only, which keeps the initialiser in the
                    // tree all the same.
                    let whole = cx(clang_getDiagnosticSpelling(d)) == "variable-sized object may not be initialized";
                    tree.incomplete |= (!foreign && !whole) || severity >= CXDiagnostic_Fatal;
                    if foreign {
                        outside += 1;
                    } else if tree.errors.len() < MAX_ERRORS {
                        tree.errors.push(cx(clang_formatDiagnostic(d, clang_defaultDiagnosticDisplayOptions())));
                    }
                }
                clang_disposeDiagnostic(d);
            }
            if outside > 0 {
                tree.errors.push(format!("另有 {outside} 個錯誤位於提交檔案以外（內容已省略）"));
            }
            let mut ctx = Ctx {
                tree: &mut tree,
                parent: None,
                own: &own,
                file_cache: HashMap::new(),
                tu,
                lhs_tokens: HashMap::new(),
                tokens: Tokens { budget: TOKEN_BUDGET, lexed: HashMap::new() },
            };
            clang_visitChildren(clang_getTranslationUnitCursor(tu), visit, &mut ctx as *mut Ctx as CXClientData);
            clang_disposeTranslationUnit(tu);
        }
        clang_disposeIndex(index);
    }
    tree
}

// ------------------------------------------------------------------ derived helpers
const TRANSPARENT: &[&str] = &["UnexposedExpr", "ParenExpr"];
const DROPPED: &[&str] = &["TypeRef", "TemplateRef", "NamespaceRef", "OverloadedDeclRef", "UsingDirective"];
pub const FUNC_KINDS: &[&str] = &["FunctionDecl", "CXXMethod", "FunctionTemplate", "CXXConstructor", "CXXDestructor"];

impl Tree {
    /// Indices of function definitions located in the submission's own files.
    pub fn functions(&self) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|&i| FUNC_KINDS.contains(&self.nodes[i].kind.as_str()) && self.nodes[i].is_def)
            .collect()
    }

    pub fn user_func_usrs(&self) -> HashSet<&str> {
        self.functions().into_iter().map(|i| self.nodes[i].usr.as_str()).filter(|u| !u.is_empty()).collect()
    }

    /// Like `user_func_usrs`, but only definitions that are sure to be what a call runs.
    pub fn emitted_func_usrs(&self) -> HashSet<&str> {
        let defs = self.functions().into_iter().filter(|&i| !self.nodes[i].inline_c_def);
        defs.map(|i| self.nodes[i].usr.as_str()).filter(|u| !u.is_empty()).collect()
    }

    /// Children with transparent wrapper nodes (implicit casts, parentheses) flattened away.
    pub fn eff_children(&self, i: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for &c in &self.nodes[i].children {
            let k = self.nodes[c].kind.as_str();
            if DROPPED.contains(&k) {
                continue;
            }
            if TRANSPARENT.contains(&k) {
                out.extend(self.eff_children(c));
            } else {
                out.push(c);
            }
        }
        out
    }

    /// A call that depends on a template parameter refers to no declaration and has no spelling:
    /// its name and candidates are on the `OverloadedDeclRef` below the callee.
    fn name_dependent_call(&mut self, i: usize) {
        let n = &self.nodes[i];
        if n.kind != "CallExpr" || !n.spelling.is_empty() || !n.ref_usr.is_empty() {
            return;
        }
        let Some(&first) = n.children.first() else { return };
        let callee = self.peel(first);
        let named = self.nodes[callee].children.iter().find(|&&c| self.nodes[c].kind == "OverloadedDeclRef");
        if let Some(&r) = named {
            self.nodes[i].callee = self.nodes[r].spelling.clone();
            self.nodes[i].targets = self.nodes[r].targets.clone();
        }
    }

    /// Skip transparent wrappers downwards.
    pub fn peel(&self, mut i: usize) -> usize {
        while TRANSPARENT.contains(&self.nodes[i].kind.as_str()) {
            match self.eff_children(i).first() {
                Some(&c) => i = c,
                None => break,
            }
        }
        i
    }

    /// Identifier- and literal-free label used for structural comparison.
    pub fn label(&self, i: usize, user: &HashSet<&str>) -> String {
        let n = &self.nodes[i];
        match n.kind.as_str() {
            "UnaryOperator" | "BinaryOperator" | "CompoundAssignOperator" => format!("{}{}", n.kind, n.op),
            "CallExpr" => {
                if user.contains(n.ref_usr.as_str()) {
                    "CallExpr:user".into()
                } else {
                    format!("CallExpr:{}", n.spelling)
                }
            }
            "DeclRefExpr" => "Ref".into(),
            k => k.to_string(),
        }
    }

    pub fn subtree(&self, i: usize, out: &mut Vec<usize>) {
        out.push(i);
        for &c in &self.nodes[i].children {
            self.subtree(c, out);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AstFeatures {
    /// root-to-node label paths of length <= 3 (sibling order is ignored -> robust to statement reordering)
    pub paths: HashMap<u64, f64>,
    /// hashes of whole subtrees with 4..=80 nodes (CloneDR-style)
    pub subtrees: HashMap<u64, f64>,
    pub n_nodes: usize,
    pub n_funcs: usize,
}

pub fn features(tree: &Tree) -> AstFeatures {
    let user = tree.user_func_usrs();
    let mut f = AstFeatures::default();
    fn go(t: &Tree, i: usize, user: &HashSet<&str>, stack: &mut Vec<String>, f: &mut AstFeatures) -> (u64, usize) {
        stack.push(t.label(i, user));
        f.n_nodes += 1;
        let from = stack.len().saturating_sub(3);
        *f.paths.entry(fnv(stack[from..].iter())).or_insert(0.0) += 1.0;
        let mut size = 1;
        let mut parts = vec![stack.last().unwrap().clone()];
        for c in t.eff_children(i) {
            let (h, s) = go(t, c, user, stack, f);
            parts.push(format!("{h:x}"));
            size += s;
        }
        stack.pop();
        let h = fnv(parts.iter());
        if (4..=80).contains(&size) {
            *f.subtrees.entry(h).or_insert(0.0) += 1.0;
        }
        (h, size)
    }
    for func in tree.functions() {
        f.n_funcs += 1;
        go(tree, func, &user, &mut Vec::new(), &mut f);
    }
    f
}

/// Parse a C++ snippet of our own for tests (submissions are only ever parsed by the sandboxed
/// worker). None = libclang is missing and the test should be skipped; CI sets
/// `CODESIM_REQUIRE_TOOLS` so that a skip cannot pass unnoticed there.
#[cfg(test)]
pub(crate) fn snippet(src: &str, check: impl FnOnce(&Tree, &Path)) {
    if let Err(e) = init() {
        assert!(std::env::var_os("CODESIM_REQUIRE_TOOLS").is_none(), "libclang is required: {e}");
        eprintln!("skipped: libclang is not available");
        return;
    }
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("codesim-snippet-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = dir.join("main.cpp");
    std::fs::write(&main, src).unwrap();
    let tree = parse(&[main.as_path()], &[main.as_path()], Lang::Cpp, &[]);
    assert!(tree.errors.is_empty(), "snippet does not parse: {:?}", tree.errors);
    check(&tree, &main);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(test)]
pub(crate) mod samples {
    pub const SUM_PRODUCT: &str = "int f(int *v, int n) {
    int sum = 0;
    int prod = 1;
    for (int i = 0; i < n; ++i) {
        sum += *(v + i);
        prod *= *(v + i);
    }
    return sum - prod;
}";
    /// SUM_PRODUCT with its independent statements swapped
    pub const REORDERED: &str = "int f(int *v, int n) {
    int prod = 1;
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        prod *= *(v + i);
        sum += *(v + i);
    }
    return sum - prod;
}";
    /// SUM_PRODUCT with every identifier renamed
    pub const RENAMED: &str = "int total(int *data, int count) {
    int acc = 0;
    int mul = 1;
    for (int k = 0; k < count; ++k) {
        acc += *(data + k);
        mul *= *(data + k);
    }
    return acc - mul;
}";
    /// a different program of similar size
    pub const UNRELATED: &str = "int gcd(int a, int b) {
    if (b == 0) return a;
    return gcd(b, a % b);
}
bool prime(int x) {
    if (x < 2) return false;
    int d = 2;
    while (d * d <= x) {
        if (x % d == 0) return false;
        d++;
    }
    return true;
}";
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;
    use crate::util::weighted_jaccard;

    /// (path similarity, subtree similarity)
    fn compare(a: &str, b: &str) -> Option<(f64, f64)> {
        let mut out = None;
        snippet(a, |x, _| {
            snippet(b, |y, _| {
                let (x, y) = (features(x), features(y));
                out = Some((weighted_jaccard(&x.paths, &y.paths), weighted_jaccard(&x.subtrees, &y.subtrees)));
            })
        });
        out
    }

    #[test]
    fn renaming_is_invisible() {
        let Some((paths, subtrees)) = compare(SUM_PRODUCT, RENAMED) else { return };
        assert_eq!((paths, subtrees), (1.0, 1.0));
    }

    #[test]
    fn statement_order_does_not_change_paths() {
        let Some((paths, subtrees)) = compare(SUM_PRODUCT, REORDERED) else { return };
        assert_eq!(paths, 1.0);
        // Whole-subtree hashes include the order of children on purpose, so every ancestor of a moved
        // statement changes and only the untouched inner subtrees still match (0.38 here). The range
        // pins that: a change to the hashing has to be a deliberate decision.
        assert!((0.3..0.5).contains(&subtrees), "{subtrees}");
    }

    #[test]
    fn subtrees_see_the_order_of_dependent_statements() {
        let a = "int f(int x) { x = x + 1; x = x * 2; return x; }";
        let b = "int f(int x) { x = x * 2; x = x + 1; return x; }";
        let Some((paths, subtrees)) = compare(a, b) else { return };
        // the two programs compute different values, which the paths cannot tell
        assert_eq!(paths, 1.0);
        assert!(subtrees < 1.0, "{subtrees}");
    }

    #[test]
    fn unrelated_programs_score_low() {
        let Some((paths, subtrees)) = compare(SUM_PRODUCT, UNRELATED) else { return };
        assert!(paths < 0.5 && subtrees < 0.2, "paths {paths}, subtrees {subtrees}");
    }

    /// locations (line, column) reported by the default rule R01
    fn r01(src: &str) -> Option<Vec<String>> {
        let rules = crate::rules::load_rules(None).unwrap().0;
        let rules: Vec<_> = rules.into_iter().filter(|r| r.id == "R01").collect();
        let mut out = None;
        snippet(src, |tree, file| {
            let files = [file.to_path_buf()];
            let input = crate::rules::StaticInput {
                sub: "t",
                lang: Lang::Cpp,
                files: &files,
                tree: Some(tree),
                ast_unavailable: "",
                ast_unverified: None,
                diags: None,
            };
            let result = crate::rules::check_static(&input, &rules).unwrap().remove(0);
            out = Some(result.hits.into_iter().map(|h| h.loc).collect());
        });
        out
    }

    #[test]
    fn r01_catches_reversed_and_macro_subscripts() {
        let src = "#define GET(a, i) a[i]
int f(int *arr, int i) {
    int x = arr[i];
    int y = i[arr];
    int z = GET(arr, i);
    return x + y + z;
}";
        let Some(hits) = r01(src) else { return };
        assert_eq!(hits, ["3:13", "4:13", "5:13"]);
    }

    #[test]
    fn r01_accepts_pointer_arithmetic() {
        let Some(hits) = r01("int f(int *arr, int i) { return *(arr + i) + *arr; }") else { return };
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn diagnostics_never_quote_other_files() {
        if init().is_err() {
            eprintln!("skipped: libclang is not available");
            return;
        }
        let dir = std::env::temp_dir().join(format!("codesim-ast-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (main, other) = (dir.join("main.cpp"), dir.join("other.txt"));
        std::fs::write(&other, "FOREIGN_CONTENT x;\n").unwrap();
        std::fs::write(&main, "#include \"other.txt\"\nint main() { return OWN_NAME; }\n").unwrap();
        let tree = parse(&[main.as_path()], &[main.as_path()], Lang::Cpp, &[]);
        std::fs::remove_dir_all(&dir).unwrap();
        let errors = tree.errors.join("\n");
        assert!(!errors.contains("FOREIGN_CONTENT"), "{errors}");
        assert!(errors.contains("OWN_NAME") && errors.contains("提交檔案以外"), "{errors}");
    }
}
