//! Submission / test-case discovery.
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Lang {
    Cpp,
    C,
    Python,
}

impl Lang {
    pub fn name(self) -> &'static str {
        match self {
            Lang::Cpp => "cpp",
            Lang::C => "c",
            Lang::Python => "python",
        }
    }
    fn from_ext(ext: &str) -> Option<Lang> {
        // the one case that matters: GCC compiles `.C` as C++
        if ext == "C" {
            return Some(Lang::Cpp);
        }
        match ext.to_ascii_lowercase().as_str() {
            "cpp" | "cc" | "cxx" | "c++" => Some(Lang::Cpp),
            "c" => Some(Lang::C),
            "py" => Some(Lang::Python),
            _ => None,
        }
    }
}

fn is_header(ext: &str) -> bool {
    matches!(ext.to_ascii_lowercase().as_str(), "h" | "hpp" | "hh" | "hxx")
}

#[derive(Clone, Debug)]
pub struct Submission {
    pub name: String,
    pub lang: Lang,
    /// Directory the paths below are relative to.
    pub base: PathBuf,
    pub sources: Vec<PathBuf>,
    pub headers: Vec<PathBuf>,
}

impl Submission {
    /// Headers, then sources, one by one; a file that cannot be read is empty.
    pub fn read_files(&self) -> Vec<Vec<u8>> {
        self.headers.iter().chain(&self.sources).map(|p| fs::read(p).unwrap_or_default()).collect()
    }

    pub fn read_all(&self) -> String {
        self.headers
            .iter()
            .chain(&self.sources)
            .map(|p| String::from_utf8_lossy(&fs::read(p).unwrap_or_default()).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn ext_of(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        // never follow symlinks out of the submission directory
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.is_dir() {
            walk(&p, out);
        } else if meta.is_file() {
            out.push(p);
        }
    }
}

/// The common code: one source file, or a directory that is read like the one of a submission.
pub fn discover_base(path: &Path) -> Result<Submission> {
    // `discover` skips names that start with a dot, so no submission can have this one
    let name = ".base".to_string();
    if path.is_dir() {
        let Some(sub) = from_dir(path, name) else { bail!("{} 內找不到任何原始碼", path.display()) };
        return Ok(sub);
    }
    let Some(lang) = Lang::from_ext(&ext_of(path)) else { bail!("不支援的共用程式碼：{}", path.display()) };
    let base = path.parent().unwrap_or(Path::new("")).to_path_buf();
    Ok(Submission { name, lang, base, sources: vec![path.to_path_buf()], headers: vec![] })
}

fn from_dir(dir: &Path, name: String) -> Option<Submission> {
    let mut files = Vec::new();
    walk(dir, &mut files);
    let sources: Vec<_> = files.iter().filter(|p| Lang::from_ext(&ext_of(p)).is_some()).cloned().collect();
    let headers: Vec<_> = files.iter().filter(|p| is_header(&ext_of(p))).cloned().collect();
    let langs: Vec<Lang> = sources.iter().filter_map(|p| Lang::from_ext(&ext_of(p))).collect();
    let lang = if langs.contains(&Lang::Cpp) { Lang::Cpp } else { *langs.iter().min()? };
    Some(Submission { name, lang, base: dir.to_path_buf(), sources, headers })
}

/// A submission is either a single source file, or a sub-directory of sources.
pub fn discover(root: &Path) -> Result<Vec<Submission>> {
    let mut entries: Vec<_> = fs::read_dir(root)?.flatten().map(|e| e.path()).collect();
    entries.sort();
    let mut subs = Vec::new();
    for entry in entries {
        let fname = entry.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if fname.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&entry) else { continue };
        if meta.is_file() {
            if let Some(lang) = Lang::from_ext(&ext_of(&entry)) {
                let name = entry.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                subs.push(Submission { name, lang, base: root.to_path_buf(), sources: vec![entry], headers: vec![] });
            }
        } else if meta.is_dir() {
            subs.extend(from_dir(&entry, fname));
        }
    }
    let mut names: Vec<&str> = subs.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
        bail!("重複的提交名稱: {}", w[0]);
    }
    Ok(subs)
}

#[derive(Clone, Debug)]
pub struct TestCase {
    pub name: String,
    pub input: Option<PathBuf>,
    pub expected: Option<Vec<u8>>,
}

pub fn discover_tests(root: Option<&Path>) -> Result<Vec<TestCase>> {
    let Some(root) = root else {
        return Ok(vec![TestCase { name: "empty".into(), input: None, expected: None }]);
    };
    let mut ins: Vec<_> = fs::read_dir(root)?.flatten().map(|e| e.path()).filter(|p| ext_of(p) == "in").collect();
    ins.sort();
    if ins.is_empty() {
        bail!("{} 內找不到任何 *.in 測資", root.display());
    }
    Ok(ins
        .into_iter()
        .map(|p| {
            let expected = fs::read(p.with_extension("out")).or_else(|_| fs::read(p.with_extension("ans"))).ok();
            TestCase { name: p.file_stem().unwrap().to_string_lossy().into_owned(), input: Some(p), expected }
        })
        .collect())
}

/// OJ-style comparison: ignore trailing spaces per line and trailing blank lines.
pub fn normalize_output(b: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(b).replace("\r\n", "\n");
    let mut lines: Vec<&str> = text.split('\n').map(str::trim_end).collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    lines.join("\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_mean_what_they_mean_to_gcc() {
        assert_eq!(Lang::from_ext("C"), Some(Lang::Cpp));
        assert_eq!(Lang::from_ext("c"), Some(Lang::C));
        assert_eq!(Lang::from_ext("CPP"), Some(Lang::Cpp));
        assert_eq!(Lang::from_ext("Py"), Some(Lang::Python));
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_output(b"1 2 \r\n3\n\n\n"), b"1 2\n3");
    }
}
