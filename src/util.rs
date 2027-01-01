//! Small shared helpers: hashing and set / multiset similarity metrics.
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

/// FNV-1a 64-bit: stable across runs and platforms (unlike `DefaultHasher`).
pub fn fnv<I: IntoIterator<Item = S>, S: AsRef<[u8]>>(parts: I) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for b in p.as_ref() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0x1f;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn jaccard<T: Eq + Hash>(a: &HashSet<T>, b: &HashSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    inter / (a.len() as f64 + b.len() as f64 - inter)
}

/// Multiset Jaccard: sum(min) / sum(max).
pub fn weighted_jaccard<T: Eq + Hash>(a: &HashMap<T, f64>, b: &HashMap<T, f64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let (mut mn, mut mx) = (0.0, 0.0);
    for (k, va) in a {
        let vb = b.get(k).copied().unwrap_or(0.0);
        mn += va.min(vb);
        mx += va.max(vb);
    }
    for (k, vb) in b {
        if !a.contains_key(k) {
            mx += vb;
        }
    }
    if mx == 0.0 {
        1.0
    } else {
        mn / mx
    }
}

pub fn cosine<T: Eq + Hash>(a: &HashMap<T, f64>, b: &HashMap<T, f64>, log_scale: bool) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let f = |v: f64| if log_scale { v.ln_1p() } else { v };
    let dot: f64 = a.iter().map(|(k, v)| f(*v) * f(b.get(k).copied().unwrap_or(0.0))).sum();
    let na: f64 = a.values().map(|v| f(*v).powi(2)).sum::<f64>().sqrt();
    let nb: f64 = b.values().map(|v| f(*v).powi(2)).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na * nb)
    }
}

/// 2·LCS / (|a|+|b|) — order-aware sequence similarity (inputs are capped to keep it O(n²) small).
pub fn lcs_ratio<T: PartialEq>(a: &[T], b: &[T]) -> f64 {
    const CAP: usize = 3000;
    let a = &a[..a.len().min(CAP)];
    let b = &b[..b.len().min(CAP)];
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut prev = vec![0u32; b.len() + 1];
    let mut cur = vec![0u32; b.len() + 1];
    for x in a {
        for (j, y) in b.iter().enumerate() {
            cur[j + 1] = if x == y { prev[j] + 1 } else { cur[j].max(prev[j + 1]) };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    2.0 * f64::from(prev[b.len()]) / (a.len() + b.len()) as f64
}

pub fn count_map<T: Eq + Hash + Clone>(items: impl IntoIterator<Item = T>) -> HashMap<T, f64> {
    let mut m = HashMap::new();
    for i in items {
        *m.entry(i).or_insert(0.0) += 1.0;
    }
    m
}

/// Multiset difference; keys that do not occur any more are removed.
pub fn subtract<T: Eq + Hash>(from: &mut HashMap<T, f64>, base: &HashMap<T, f64>) {
    from.retain(|k, v| {
        *v -= base.get(k).copied().unwrap_or(0.0);
        *v > 0.0
    });
}

pub fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Run `work` on its own thread and fail, instead of hanging the test run, when it takes too long.
#[cfg(test)]
pub fn within<T: Send + 'static>(seconds: u64, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(work()));
    rx.recv_timeout(std::time::Duration::from_secs(seconds))
        .unwrap_or_else(|e| panic!("not finished after {seconds} s ({e})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics() {
        let a: HashSet<_> = [1, 2, 3].into_iter().collect();
        let b: HashSet<_> = [2, 3, 4].into_iter().collect();
        assert!((jaccard(&a, &b) - 0.5).abs() < 1e-9);
        assert!((lcs_ratio(&[1, 2, 3, 4], &[1, 3, 4]) - 6.0 / 7.0).abs() < 1e-9);
        let m = count_map(["x", "x", "y"]);
        assert!((weighted_jaccard(&m, &m) - 1.0).abs() < 1e-9);
        assert!((cosine(&m, &m, true) - 1.0).abs() < 1e-9);
        let mut rest = count_map(["x", "x", "y", "z"]);
        subtract(&mut rest, &count_map(["x", "y", "y"]));
        assert_eq!(rest, count_map(["x", "z"]));
        assert_eq!(fnv(["a", "b"]), fnv(["a", "b"]));
        assert_ne!(fnv(["ab"]), fnv(["a", "b"]));
    }
}
