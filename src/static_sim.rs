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

/// Greedy String Tiling with a hash index on `min_len`-grams. Returns (similarity, tiles (ia, ib, len)).
pub fn gst(a: &[&str], b: &[&str], min_len: usize) -> (f64, Vec<(usize, usize, usize)>) {
    if a.len() < min_len || b.len() < min_len {
        return (0.0, vec![]);
    }
    let mut ma = vec![false; a.len()];
    let mut mb = vec![false; b.len()];
    let mut tiles = Vec::new();
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();
    for j in 0..=b.len() - min_len {
        index.entry(hash_gram(&b[j..j + min_len])).or_default().push(j);
    }
    let ha: Vec<u64> = (0..=a.len() - min_len).map(|i| hash_gram(&a[i..i + min_len])).collect();
    loop {
        let mut best = min_len - 1;
        let mut matches: Vec<(usize, usize, usize)> = Vec::new();
        for (i, h) in ha.iter().enumerate() {
            if ma[i] {
                continue;
            }
            let Some(cands) = index.get(h) else { continue };
            for &j in cands {
                if mb[j] {
                    continue;
                }
                let mut k = 0;
                while i + k < a.len() && j + k < b.len() && a[i + k] == b[j + k] && !ma[i + k] && !mb[j + k] {
                    k += 1;
                }
                if k > best {
                    best = k;
                    matches.clear();
                    matches.push((i, j, k));
                } else if k == best && k >= min_len {
                    matches.push((i, j, k));
                }
            }
        }
        if best < min_len || matches.is_empty() {
            break;
        }
        for (i, j, k) in matches {
            if ma[i..i + k].iter().any(|x| *x) || mb[j..j + k].iter().any(|x| *x) {
                continue;
            }
            ma[i..i + k].iter_mut().for_each(|x| *x = true);
            mb[j..j + k].iter_mut().for_each(|x| *x = true);
            tiles.push((i, j, k));
        }
    }
    let covered: usize = tiles.iter().map(|t| t.2).sum();
    tiles.sort_by_key(|x| std::cmp::Reverse(x.2));
    (2.0 * covered as f64 / (a.len() + b.len()) as f64, tiles)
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
    pub gst: f64,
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
    let (g, tiles) = gst(&na, &nb, GST_MIN);
    let fa: HashMap<&str, f64> = a.features.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let fb: HashMap<&str, f64> = b.features.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let regions = tiles
        .iter()
        .take(5)
        .map(|&(ia, ib, k)| ((a.toks[ia].line, a.toks[ia + k - 1].line), (b.toks[ib].line, b.toks[ib + k - 1].line), k))
        .collect();
    StaticScores { text, token_ngram, winnow, winnow_contain, gst: g, feature: cosine(&fa, &fb, false), regions }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!((s.token_ngram - 1.0).abs() < 1e-9 && (s.gst - 1.0).abs() < 1e-9 && (s.winnow - 1.0).abs() < 1e-9);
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
    fn winnow_guarantee() {
        // any shared run of >= w+k-1 tokens yields at least one shared fingerprint
        let a: Vec<&str> = "x1 x2 q r s t u v w y x3".split(' ').collect();
        let b: Vec<&str> = "z1 z2 z3 q r s t u v w y z4 z5".split(' ').collect();
        assert!(winnow(&a, 5, 4).intersection(&winnow(&b, 5, 4)).count() >= 1);
    }
}
