//! Static similarity: regex cleaning + regex tokenizer, token n-grams, winnowing (MOSS),
//! Greedy String Tiling (JPlag), regex feature vectors and shared rare literals/comments.
use crate::lang::Lang;
use crate::util::{cosine, fnv, jaccard, lcs_ratio};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const NGRAM_K: usize = 5;
pub const WINNOW_W: usize = 4;
pub const GST_MIN: usize = 8;

fn c_lex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(?P<com>//[^\n]*|/\*[\s\S]*?\*/)"#).unwrap()
    })
}
fn py_lex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?P<str>(?:[rRbBuUfF]{0,2})(?:'''[\s\S]*?'''|"""[\s\S]*?"""|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"))|(?P<com>#[^\n]*)"#,
        )
        .unwrap()
    })
}
fn preproc() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?m)^[ \t]*#[^\n]*(?:\\\n[^\n]*)*").unwrap())
}
fn token_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(concat!(
            r#""S"|0[xX][0-9a-fA-F]+[uUlL]*|\d+\.?\d*(?:[eE][+-]?\d+)?[uUlLfF]*|\.\d+(?:[eE][+-]?\d+)?[fF]?"#,
            r"|[A-Za-z_]\w*",
            r"|<<=|>>=|->\*|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||::|[+\-*/%&|^]=|\*\*|//",
            r"|\S"
        ))
        .unwrap()
    })
}

const C_KEYWORDS: &str = "alignas alignof asm auto bool break case catch char char16_t char32_t class const \
constexpr const_cast continue decltype default delete do double dynamic_cast else enum explicit export extern \
false float for friend goto if inline int long mutable namespace new noexcept nullptr operator private protected \
public register reinterpret_cast return short signed sizeof static static_assert static_cast struct switch \
template this thread_local throw true try typedef typeid typename union unsigned using virtual void volatile \
wchar_t while size_t";
const PY_KEYWORDS: &str = "False None True and as assert async await break class continue def del elif else \
except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield";
/// Library names are kept verbatim (students cannot rename them).
const API_NAMES: &str = "std cin cout cerr endl printf scanf puts gets getchar putchar fgets fputs malloc calloc \
realloc free memset memcpy strlen strcpy strcmp qsort sort stable_sort swap max min abs fabs sqrt pow vector \
string map set unordered_map unordered_set pair make_pair queue stack deque priority_queue push_back pop_back \
emplace_back push pop front back top begin end size empty insert erase find count clear resize reverse \
accumulate lower_bound upper_bound getline ios sync_with_stdio tie main print input range len int float str list dict \
tuple sorted sum split join append extend sys stdin readline enumerate zip open exit";

fn word_set(s: &'static str) -> HashSet<&'static str> {
    s.split_whitespace().collect()
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub norm: String,
    pub line: usize,
}

#[derive(Clone, Debug, Default)]
pub struct StaticProfile {
    pub raw: String,
    pub clean_lines: Vec<String>,
    pub toks: Vec<Tok>,
    /// long string literals + comments, for "shared rare literal" evidence
    pub literals: HashSet<String>,
    pub features: Vec<(String, f64)>,
    pub fingerprints: HashSet<u64>,
    pub kgrams: HashSet<u64>,
}

impl StaticProfile {
    pub fn norm(&self) -> Vec<&str> {
        self.toks.iter().map(|t| t.norm.as_str()).collect()
    }
}

/// Blank out comments (keeping newlines) and replace string literals with a placeholder.
pub fn clean_source(src: &str, lang: Lang) -> (String, HashSet<String>) {
    let lex = if lang == Lang::Python { py_lex() } else { c_lex() };
    let mut literals = HashSet::new();
    let out = lex.replace_all(src, |c: &regex::Captures| {
        let s = &c[0];
        let body = s
            .trim_matches(|ch: char| "\"'/#* \t\r\n".contains(ch))
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let is_str = c.name("str").is_some();
        if body.chars().count() >= 6 {
            literals.insert(format!("{}{}", if is_str { "str:" } else { "com:" }, body));
        }
        if is_str {
            "\"S\"".to_string()
        } else {
            let n = s.matches('\n').count();
            if n == 0 {
                " ".to_string()
            } else {
                "\n".repeat(n)
            }
        }
    });
    let out = if lang == Lang::Python {
        out.into_owned()
    } else {
        preproc().replace_all(&out, |c: &regex::Captures| "\n".repeat(c[0].matches('\n').count())).into_owned()
    };
    (out, literals)
}

pub fn tokenize(clean: &str, lang: Lang) -> Vec<Tok> {
    static KW: OnceLock<(HashSet<&str>, HashSet<&str>, HashSet<&str>)> = OnceLock::new();
    let (ckw, pykw, api) = KW.get_or_init(|| (word_set(C_KEYWORDS), word_set(PY_KEYWORDS), word_set(API_NAMES)));
    let kw = if lang == Lang::Python { pykw } else { ckw };
    let mut toks = Vec::new();
    let (mut line, mut pos) = (1usize, 0usize);
    for m in token_re().find_iter(clean) {
        line += clean[pos..m.start()].matches('\n').count();
        pos = m.start();
        let t = m.as_str();
        let first = t.chars().next().unwrap();
        let norm = if first.is_ascii_digit() || (first == '.' && t.len() > 1) {
            "N".to_string()
        } else if first == '"' || first == '\'' {
            "S".to_string()
        } else if first.is_alphabetic() || first == '_' {
            match t {
                "int" | "long" | "short" | "unsigned" | "signed" | "size_t" if lang != Lang::Python => "INTT".into(),
                "float" | "double" if lang != Lang::Python => "FLT".into(),
                _ if kw.contains(t) || api.contains(t) => t.to_string(),
                _ => "ID".into(),
            }
        } else {
            t.to_string()
        };
        toks.push(Tok { norm, line });
    }
    toks
}

/// Default regex feature rules (name, pattern); counted on the cleaned code.
pub fn default_features() -> Vec<(String, String)> {
    [
        ("for迴圈", r"\bfor\b"),
        ("while迴圈", r"\bwhile\b"),
        ("do-while", r"\bdo\b\s*\{"),
        ("if", r"\bif\b"),
        ("else", r"\belse\b"),
        ("switch/case", r"\bcase\b"),
        ("return", r"\breturn\b"),
        ("break/continue", r"\b(?:break|continue)\b"),
        ("函式定義", r"(?m)^\s*(?:[\w:<>,\*&]+\s+)+\**\w+\s*\([^;{}]*\)\s*(?:const\s*)?\{|^\s*def\s+\w+"),
        ("陣列下標", r"[\w\)\]]\s*\["),
        ("指標運算", r"->|\*\s*\(\s*\w+\s*[+-]|\*\w+\s*\+\+|\+\+\s*\*?\w+\s*\)"),
        ("遞增遞減", r"\+\+|--"),
        ("複合指定", r"[+\-*/%&|^]="),
        ("比較運算", r"==|!=|<=|>="),
        ("邏輯運算", r"&&|\|\||\band\b|\bor\b|\bnot\b"),
        ("標準輸入", r"\bcin\b|\bscanf\b|\bgetline\b|\binput\s*\(|sys\.stdin|\bgetchar\b"),
        ("標準輸出", r"\bcout\b|\bprintf\b|\bputs\b|\bprint\s*\(|\bputchar\b"),
        ("endl", r"\bendl\b"),
        ("STL容器", r"\b(?:vector|map|set|unordered_map|unordered_set|queue|stack|deque|list|dict)\b"),
        ("排序", r"\b(?:sort|qsort|sorted|stable_sort)\b"),
        ("動態配置", r"\bnew\b|\bmalloc\b|\bcalloc\b"),
        ("struct/class", r"\b(?:struct|class)\b"),
        ("三元運算", r"\?[^:;]*:"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

fn hash_gram(g: &[&str]) -> u64 {
    fnv(g.iter())
}

fn kgram_hashes(norm: &[&str], k: usize) -> Vec<u64> {
    if norm.is_empty() {
        return vec![];
    }
    if norm.len() < k {
        return vec![hash_gram(norm)];
    }
    norm.windows(k).map(hash_gram).collect()
}

/// Schleimer–Wilkerson–Aiken winnowing: keep the rightmost minimum hash of every window.
pub fn winnow(norm: &[&str], k: usize, w: usize) -> HashSet<u64> {
    let hashes = kgram_hashes(norm, k);
    let mut fp = HashSet::new();
    if hashes.is_empty() {
        return fp;
    }
    if hashes.len() <= w {
        fp.insert(*hashes.iter().min().unwrap());
        return fp;
    }
    let mut last = usize::MAX;
    for s in 0..=hashes.len() - w {
        let mut j = s;
        for x in s..s + w {
            if hashes[x] <= hashes[j] {
                j = x;
            }
        }
        if j != last {
            fp.insert(hashes[j]);
            last = j;
        }
    }
    fp
}

/// Work (positions looked at and tokens compared) that one pair may cost, a few seconds. Ordinary
/// programs stay far below it; long repetitive ones would otherwise never finish.
const GST_BUDGET: u64 = 2_000_000_000;

pub struct Gst {
    /// None when the budget ran out: a figure from part of the tiles would only understate the pair
    pub similarity: Option<f64>,
    /// (ia, ib, len), longest first; after a cut-off, the longest ones found until then
    pub tiles: Vec<(usize, usize, usize)>,
}

/// Number the distinct tokens, so that runs compare as integers.
fn intern<'a>(tokens: &[&'a str], ids: &mut HashMap<&'a str, u32>) -> Vec<u32> {
    tokens
        .iter()
        .map(|t| {
            let next = ids.len() as u32;
            *ids.entry(t).or_insert(next)
        })
        .collect()
}

/// Greedy String Tiling with a hash index on `min_len`-grams: take all longest common unmarked
/// runs, in order of their position in `a` then `b`, and repeat with what is left.
///
/// Each round looks only at runs that cannot be extended to the left, since a longest one never can:
/// trying every start of a long run again is what makes repetitive code cubic.
pub fn gst_within(a: &[&str], b: &[&str], min_len: usize, budget: u64) -> Gst {
    if a.len() < min_len || b.len() < min_len {
        return Gst { similarity: Some(0.0), tiles: vec![] };
    }
    let mut ids = HashMap::new();
    let (a, b) = (intern(a, &mut ids), intern(b, &mut ids));
    let mut index: HashMap<&[u32], Vec<usize>> = HashMap::new();
    for (j, gram) in b.windows(min_len).enumerate() {
        index.entry(gram).or_default().push(j);
    }
    // (start in `a`, places in `b` with the same first `min_len` tokens)
    let starts: Vec<(usize, &[usize])> =
        a.windows(min_len).enumerate().filter_map(|(i, g)| index.get(g).map(|js| (i, js.as_slice()))).collect();

    let mut marked_a = vec![false; a.len()];
    let mut marked_b = vec![false; b.len()];
    let mut tiles = Vec::new();
    let mut work = 0u64;
    let mut finished = false;
    'rounds: loop {
        let free = |marked_a: &[bool], marked_b: &[bool], i: usize, j: usize| {
            i < a.len() && j < b.len() && a[i] == b[j] && !marked_a[i] && !marked_b[j]
        };
        // the length of the longest run that is left
        let mut best = min_len - 1;
        for &(i, js) in &starts {
            // a place already matched costs one step, not one per place it occurs at
            work += 1 + if marked_a[i] { 0 } else { js.len() as u64 };
            if work > budget {
                break 'rounds;
            }
            if marked_a[i] {
                continue;
            }
            for &j in js {
                let extends_left = i > 0 && j > 0 && free(&marked_a, &marked_b, i - 1, j - 1);
                // to beat `best` the run must also match at that offset
                if extends_left || !free(&marked_a, &marked_b, i, j) || !free(&marked_a, &marked_b, i + best, j + best)
                {
                    continue;
                }
                let mut k = 0;
                while free(&marked_a, &marked_b, i + k, j + k) {
                    k += 1;
                }
                best = best.max(k);
                work += k as u64;
                if work > budget {
                    break 'rounds;
                }
            }
        }
        if best < min_len {
            finished = true;
            break;
        }
        // mark the runs of that length; one that overlaps an earlier one is no longer free
        for &(i, js) in &starts {
            // a place already matched costs one step, not one per place it occurs at
            work += 1 + if marked_a[i] { 0 } else { js.len() as u64 };
            if work > budget {
                break 'rounds;
            }
            if marked_a[i] {
                continue;
            }
            for &j in js {
                let extends_left = i > 0 && j > 0 && free(&marked_a, &marked_b, i - 1, j - 1);
                if extends_left || !free(&marked_a, &marked_b, i + best - 1, j + best - 1) {
                    continue;
                }
                let mut k = 0;
                while k < best && free(&marked_a, &marked_b, i + k, j + k) {
                    k += 1;
                }
                work += k as u64;
                if k == best {
                    marked_a[i..i + k].fill(true);
                    marked_b[j..j + k].fill(true);
                    tiles.push((i, j, k));
                    break;
                }
            }
        }
    }
    let covered: usize = tiles.iter().map(|t| t.2).sum();
    tiles.sort_by_key(|x| std::cmp::Reverse(x.2));
    let similarity = finished.then(|| 2.0 * covered as f64 / (a.len() + b.len()) as f64);
    Gst { similarity, tiles }
}

pub fn build_profile(lang: Lang, src: &str, feature_rules: &[(String, Regex)]) -> StaticProfile {
    let (clean, literals) = clean_source(src, lang);
    let clean_lines: Vec<String> =
        clean.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).filter(|l| !l.is_empty()).collect();
    let toks = tokenize(&clean, lang);
    let features = feature_rules.iter().map(|(n, re)| (n.clone(), re.find_iter(&clean).count() as f64)).collect();
    let mut p = StaticProfile { raw: src.to_string(), clean_lines, toks, literals, features, ..Default::default() };
    let norm = p.norm();
    let fingerprints = winnow(&norm, NGRAM_K, WINNOW_W);
    let kgrams = kgram_hashes(&norm, NGRAM_K).into_iter().collect();
    p.fingerprints = fingerprints;
    p.kgrams = kgrams;
    p
}

/// idf weight per fingerprint: boilerplate shared by the whole cohort counts less.
pub fn cohort_idf<'a>(profiles: impl Iterator<Item = &'a StaticProfile>) -> HashMap<u64, f64> {
    let mut df: HashMap<u64, f64> = HashMap::new();
    let mut n = 0.0;
    for p in profiles {
        n += 1.0;
        for h in &p.fingerprints {
            *df.entry(*h).or_insert(0.0) += 1.0;
        }
    }
    df.into_iter().map(|(h, c)| (h, (1.0 + n / c).ln())).collect()
}

/// (lines in A, lines in B, token count) of one matched tile
pub type Region = ((usize, usize), (usize, usize), usize);

pub struct StaticScores {
    pub text: f64,
    pub token_ngram: f64,
    pub winnow: f64,
    pub winnow_contain: f64,
    /// None when it could not be computed within `GST_BUDGET`
    pub gst: Option<f64>,
    pub feature: f64,
    pub regions: Vec<Region>,
}

pub fn static_similarity(a: &StaticProfile, b: &StaticProfile, idf: &HashMap<u64, f64>) -> StaticScores {
    let text = lcs_ratio(&a.clean_lines, &b.clean_lines);
    let token_ngram = jaccard(&a.kgrams, &b.kgrams);
    let w = |h: &u64| idf.get(h).copied().unwrap_or(1.0);
    let inter: Vec<&u64> = a.fingerprints.intersection(&b.fingerprints).collect();
    // an empty f64 sum is -0.0; adding 0.0 keeps reports from printing it
    let w_inter = inter.iter().map(|h| w(h)).sum::<f64>() + 0.0;
    let w_union: f64 = a.fingerprints.union(&b.fingerprints).map(w).sum();
    let winnow = if w_union > 0.0 { w_inter / w_union } else { 0.0 };
    let frac = |n: usize| if n == 0 { 0.0 } else { inter.len() as f64 / n as f64 };
    let winnow_contain = frac(a.fingerprints.len()).max(frac(b.fingerprints.len()));
    let (na, nb) = (a.norm(), b.norm());
    let g = gst_within(&na, &nb, GST_MIN, GST_BUDGET);
    let fa: HashMap<&str, f64> = a.features.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let fb: HashMap<&str, f64> = b.features.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let regions = g
        .tiles
        .iter()
        .take(5)
        .map(|&(ia, ib, k)| ((a.toks[ia].line, a.toks[ia + k - 1].line), (b.toks[ib].line, b.toks[ib + k - 1].line), k))
        .collect();
    let feature = cosine(&fa, &fb, false);
    StaticScores { text, token_ngram, winnow, winnow_contain, gst: g.similarity, feature, regions }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (similarity, tiles) of a search that ran to the end
    fn gst(a: &[&str], b: &[&str], min_len: usize) -> (f64, Vec<(usize, usize, usize)>) {
        let g = gst_within(a, b, min_len, GST_BUDGET);
        (g.similarity.unwrap(), g.tiles)
    }

    #[test]
    fn clean_and_tokenize() {
        let (c, lits) = clean_source("int a = 1; // hello world\nchar *s = \"some text\";\n#include <x>\n", Lang::Cpp);
        assert!(!c.contains("hello") && !c.contains("include"));
        assert!(lits.contains("com:hello world") && lits.contains("str:some text"));
        let n: Vec<String> = tokenize(&c, Lang::Cpp).into_iter().map(|t| t.norm).collect();
        assert_eq!(n[..5], ["INTT", "ID", "=", "N", ";"]);
        assert!(n.contains(&"S".to_string()));
    }

    #[test]
    fn python_builtins_are_kept() {
        let norm = |src, lang| tokenize(src, lang).into_iter().map(|t| t.norm).collect::<Vec<_>>();
        assert_eq!(norm("x = int(float(y))", Lang::Python), ["ID", "=", "int", "(", "float", "(", "ID", ")", ")"]);
        // in C and C++ the same words are still folded into type classes
        assert_eq!(norm("int x; float y;", Lang::Cpp), ["INTT", "ID", ";", "FLT", "ID", ";"]);
    }

    #[test]
    fn renaming_is_invisible() {
        let f: Vec<(String, Regex)> = vec![];
        let a = build_profile(Lang::Cpp, "int main(){int total=0;for(int i=0;i<10;i++){total+=i*2;}return total;}", &f);
        let b = build_profile(Lang::Cpp, "int main(){int s=0;for(int k=0;k<99;k++){s+=k*7;}return s;}", &f);
        let idf = cohort_idf([&a, &b].into_iter());
        let s = static_similarity(&a, &b, &idf);
        assert!((s.token_ngram - 1.0).abs() < 1e-9 && (s.winnow - 1.0).abs() < 1e-9);
        assert!((s.gst.unwrap() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn gst_finds_moved_block() {
        let a: Vec<&str> = "a b c d e f g h i j k l m n o p".split(' ').collect();
        let b: Vec<&str> = "i j k l m n o p a b c d e f g h".split(' ').collect();
        let (s, tiles) = gst(&a, &b, 8);
        assert!((s - 1.0).abs() < 1e-9);
        assert_eq!(tiles.len(), 2);
    }

    #[test]
    fn gst_out_of_budget_gives_no_score() {
        // tiles of 30, 20 and 10 tokens between separators that occur on one side only
        let words: Vec<String> = (0..60).map(|i| format!("w{i}")).collect();
        let w: Vec<&str> = words.iter().map(String::as_str).collect();
        let a = [&w[..30], &["|"], &w[30..50], &["|"], &w[50..]].concat();
        let b = [&w[..30], &["#"], &w[30..50], &["#"], &w[50..]].concat();
        let full = gst_within(&a, &b, 8, GST_BUDGET);
        assert_eq!(full.tiles, [(0, 0, 30), (31, 31, 20), (52, 52, 10)]);
        // with less, what was found is the start of the full answer and there is no score
        let mut partial = 0;
        for budget in 0..1000 {
            let g = gst_within(&a, &b, 8, budget);
            assert_eq!(g.tiles[..], full.tiles[..g.tiles.len()], "{budget}");
            if g.similarity.is_some() {
                assert_eq!((g.similarity, g.tiles.len()), (full.similarity, 3), "{budget}");
            } else {
                partial += u32::from(!g.tiles.is_empty());
            }
        }
        assert!(partial > 0 && gst_within(&a, &b, 8, 0).similarity.is_none());
    }

    #[test]
    fn winnow_guarantee() {
        // any shared run of >= w+k-1 tokens yields at least one shared fingerprint
        let a: Vec<&str> = "x1 x2 q r s t u v w y x3".split(' ').collect();
        let b: Vec<&str> = "z1 z2 z3 q r s t u v w y z4 z5".split(' ').collect();
        assert!(winnow(&a, 5, 4).intersection(&winnow(&b, 5, 4)).count() >= 1);
    }

    #[test]
    fn gst_stays_fast_on_repetitive_code() {
        let (similarity, tiles) = crate::util::within(60, || {
            let src = "x = 1 ; ".repeat(4000);
            let a: Vec<&str> = src.split_whitespace().collect();
            let (similarity, tiles) = gst(&a, &a, GST_MIN);
            (similarity, tiles)
        });
        assert_eq!((similarity, tiles), (1.0, vec![(0, 0, 16_000)]));
    }

    /// Places that are already matched cost next to nothing to pass over, however often they occur.
    #[test]
    fn gst_does_not_charge_for_places_that_are_already_matched() {
        // one unit of 10 tokens, 100 times: each of the ~1000 starts has ~100 places in the other, and
        // the first tile matches all of them. The budget covers one pass over those places, not three
        let unit: Vec<String> = (0..10).map(|i| format!("t{i}")).collect();
        let a: Vec<&str> = std::iter::repeat_n(&unit, 100).flatten().map(String::as_str).collect();
        let g = gst_within(&a, &a, 8, 150_000);
        assert_eq!((g.similarity, g.tiles), (Some(1.0), vec![(0, 0, 1000)]));
    }

    /// The straightforward Greedy String Tiling that `gst` has to agree with.
    fn gst_naive(a: &[&str], b: &[&str], min_len: usize) -> (f64, Vec<(usize, usize, usize)>) {
        if a.len() < min_len || b.len() < min_len {
            return (0.0, vec![]);
        }
        let (mut ma, mut mb) = (vec![false; a.len()], vec![false; b.len()]);
        let mut tiles = Vec::new();
        loop {
            let mut best = min_len;
            let mut matches = Vec::new();
            for i in 0..a.len() {
                for j in 0..b.len() {
                    let mut k = 0;
                    while i + k < a.len() && j + k < b.len() && a[i + k] == b[j + k] && !ma[i + k] && !mb[j + k] {
                        k += 1;
                    }
                    if k > best {
                        best = k;
                        matches.clear();
                    }
                    if k == best {
                        matches.push((i, j, k));
                    }
                }
            }
            if matches.is_empty() {
                break;
            }
            for (i, j, k) in matches {
                if ma[i..i + k].iter().chain(&mb[j..j + k]).any(|x| *x) {
                    continue;
                }
                ma[i..i + k].fill(true);
                mb[j..j + k].fill(true);
                tiles.push((i, j, k));
            }
        }
        let covered: usize = tiles.iter().map(|t| t.2).sum();
        tiles.sort_by_key(|x| std::cmp::Reverse(x.2));
        (2.0 * covered as f64 / (a.len() + b.len()) as f64, tiles)
    }

    #[test]
    fn gst_agrees_with_the_naive_algorithm() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        const WORDS: &[&str] = &["a", "b", "c", "d", "e", "f"];
        for round in 0..3000 {
            // few words and copied blocks: many matches that overlap and tie
            let alphabet = 1 + next(WORDS.len());
            let min_len = 2 + next(5);
            let mut a: Vec<&str> = (0..next(60)).map(|_| WORDS[next(alphabet)]).collect();
            let mut b: Vec<&str> = (0..next(60)).map(|_| WORDS[next(alphabet)]).collect();
            for _ in 0..next(5) {
                if a.is_empty() {
                    break;
                }
                let from = next(a.len());
                let block: Vec<&str> = a[from..from + 1 + next(a.len() - from)].to_vec();
                let into = if next(2) == 0 { &mut a } else { &mut b };
                let at = next(into.len() + 1);
                into.splice(at..at, block);
                into.truncate(200);
            }
            assert_eq!(gst(&a, &b, min_len), gst_naive(&a, &b, min_len), "round {round}: {a:?} {b:?} {min_len}");
        }
    }
}
