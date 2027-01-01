//! Asks the website once a day whether there is a newer version of the app.
use crate::i18n::{Lang, lang};
use serde_json::{Value, json};
use std::{io, path::{Path, PathBuf}, time::{Duration, SystemTime, UNIX_EPOCH}};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const ADDRESS: &str = "https://quietbox-dpi.github.io/latest.json";
const DAY: u64 = 24 * 60 * 60;

#[derive(Debug, PartialEq)]
pub struct Latest {
    pub version: String,
    /// In the language of the user.
    pub changes: Vec<String>,
}

impl Latest {
    pub fn is_new(&self) -> bool {
        newer(&self.version, VERSION)
    }
}

/// What the app remembers, in a file next to the configuration, which belongs to the engine.
pub struct Updates {
    file: PathBuf,
    pub on: bool,
    /// In seconds since 1970.
    checked: u64,
    /// The version the user does not want to hear about again.
    pub hidden: String,
}

impl Updates {
    pub fn load(config: &Path) -> Self {
        let file = config.with_file_name("updates.json");
        let v: Value = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Updates { file, on: v["on"].as_bool().unwrap_or(true), checked: v["checked"].as_u64().unwrap_or(0), hidden: v["hidden"].as_str().unwrap_or_default().into() }
    }

    pub fn save(&self) -> io::Result<()> {
        std::fs::create_dir_all(self.file.parent().unwrap_or(&self.file))?;
        std::fs::write(&self.file, json!({ "on": self.on, "checked": self.checked, "hidden": self.hidden }).to_string())
    }

    /// Also when the clock was set back, or it could take years.
    pub fn due(&self) -> bool {
        self.on && now().abs_diff(self.checked) >= DAY
    }

    pub fn checked_now(&mut self) {
        self.checked = now();
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Nothing if the website cannot be reached: the next try comes soon enough.
pub async fn fetch() -> Option<Latest> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().ok()?;
    let answer = client.get(ADDRESS).send().await.ok()?.error_for_status().ok()?;
    read(&answer.bytes().await.ok()?)
}

fn read(json: &[u8]) -> Option<Latest> {
    let all: Value = serde_json::from_slice(json).ok()?;
    let app = &all["desktop"];
    let changes = &app["changes"][match lang() {
        Lang::Tr => "tr",
        Lang::En => "en",
        Lang::Ru => "ru",
    }];
    Some(Latest {
        version: app["version"].as_str()?.into(),
        changes: changes.as_array()?.iter().filter_map(|c| c.as_str().map(Into::into)).collect(),
    })
}

fn newer(a: &str, b: &str) -> bool {
    matches!((order(a), order(b)), (Some(a), Some(b)) if a > b)
}

/// The numbers without the zeros at the end, so that 0.3 is 0.3.0. A test version such as 0.3-testing comes before 0.3.
fn order(version: &str) -> Option<(Vec<u32>, bool)> {
    let version = version.trim_start_matches('v');
    let (numbers, test) = version.split_once('-').map_or((version, false), |(n, _)| (n, true));
    let mut numbers = numbers.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u32>>>()?;
    while numbers.last() == Some(&0) {
        numbers.pop();
    }
    Some((numbers, !test))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        for (a, b) in [("v0.4-testing", "0.3.0-testing"), ("0.10", "0.9"), ("v0.3", "0.3.0-testing"), ("v0.3.1-testing", "0.3.0"), ("1", "0.9.9")] {
            assert!(newer(a, b) && !newer(b, a), "{a} {b}");
        }
        for (a, b) in [("v0.3-testing", "0.3.0-testing"), ("v0.3", "0.3.0"), ("", "0.3.0"), ("new", "0.3.0"), ("v0.x", "0.3.0"), ("v9", "?")] {
            assert!(!newer(a, b), "{a} {b}");
        }
    }

    #[test]
    fn reads_the_file_of_the_website() {
        let json = br#"{"desktop": {"version": "v0.4", "changes": {"tr": ["Bir", "Iki"], "en": ["One"]}}}"#;
        assert_eq!(read(json), Some(Latest { version: "v0.4".into(), changes: vec!["Bir".into(), "Iki".into()] }));
        for bad in ["", "<html>", "[]", "{}", r#"{"desktop": {"version": 4, "changes": {"tr": []}}}"#, r#"{"desktop": {"version": "v0.4"}}"#] {
            assert_eq!(read(bad.as_bytes()), None, "{bad}");
        }
    }
}
