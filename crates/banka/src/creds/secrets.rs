use std::collections::BTreeMap;

use anyhow::{Context, Result};
use banka_net::policy::NamePattern;
use http::HeaderName;
use serde::{Deserialize, Serialize};

use crate::paths::Paths;
use crate::util::{hex, random, read_json_opt, write_json};

pub struct Known {
    pub name: &'static str,
    pub env: &'static str,
    pub hosts: &'static [&'static str],
    pub prefix: &'static str,
}

#[rustfmt::skip]
pub const KNOWN: &[Known] = &[
    Known { name: "anthropic", env: "ANTHROPIC_API_KEY", hosts: &["api.anthropic.com"], prefix: "sk-ant-api03-" },
    Known { name: "copilot", env: "COPILOT_GITHUB_TOKEN", hosts: &["api.github.com", "github.com", "*.githubcopilot.com"], prefix: "gho_" },
    Known { name: "deepseek", env: "DEEPSEEK_API_KEY", hosts: &["api.deepseek.com"], prefix: "sk-" },
    Known { name: "gemini", env: "GEMINI_API_KEY", hosts: &["generativelanguage.googleapis.com"], prefix: "AIza" },
    Known { name: "github", env: "GH_TOKEN", hosts: &["api.github.com", "github.com", "uploads.github.com", "raw.githubusercontent.com"], prefix: "gho_" },
    Known { name: "gitlab", env: "GITLAB_TOKEN", hosts: &["gitlab.com"], prefix: "glpat-" },
    Known { name: "groq", env: "GROQ_API_KEY", hosts: &["api.groq.com"], prefix: "gsk_" },
    Known { name: "huggingface", env: "HF_TOKEN", hosts: &["huggingface.co", "*.huggingface.co"], prefix: "hf_" },
    Known { name: "mistral", env: "MISTRAL_API_KEY", hosts: &["api.mistral.ai"], prefix: "" },
    Known { name: "npm", env: "NPM_TOKEN", hosts: &["registry.npmjs.org"], prefix: "npm_" },
    Known { name: "openai", env: "OPENAI_API_KEY", hosts: &["api.openai.com"], prefix: "sk-proj-" },
    Known { name: "openrouter", env: "OPENROUTER_API_KEY", hosts: &["openrouter.ai"], prefix: "sk-or-v1-" },
    Known { name: "xai", env: "XAI_API_KEY", hosts: &["api.x.ai"], prefix: "xai-" },
];

pub fn known(name: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| k.name == name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Info {
    pub env: String,
    pub hosts: Vec<String>,
    pub placeholder: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Secret {
    #[serde(flatten)]
    pub info: Info,
    pub value: String,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Secrets(pub BTreeMap<String, Secret>);

fn path(paths: &Paths) -> std::path::PathBuf {
    paths.credentials.join("secrets.json")
}

pub fn placeholder(prefix: &str) -> String {
    format!("{prefix}banka{}", hex(&random::<20>()))
}

pub fn parse_header(s: &str) -> Result<HeaderName, String> {
    const REFUSED: &[&str] = &[
        "connection",
        "content-length",
        "cookie",
        "expect",
        "host",
        "origin",
        "proxy-authorization",
        "te",
        "transfer-encoding",
        "upgrade",
    ];
    let name: HeaderName = s.parse().map_err(|_| format!("bad header name {s:?}"))?;
    if REFUSED.contains(&name.as_str()) || name.as_str().starts_with("access-control-") {
        return Err(format!("{name} is not a header for secrets"));
    }
    Ok(name)
}

impl Info {
    pub fn header_names(&self) -> Result<Vec<HeaderName>> {
        self.headers.iter().map(|h| parse_header(h).map_err(anyhow::Error::msg)).collect()
    }

    pub fn patterns(&self) -> Result<Vec<NamePattern>> {
        self.hosts.iter().map(|h| h.parse().with_context(|| format!("bad host {h}"))).collect()
    }
}

impl Secrets {
    pub fn load(paths: &Paths) -> Result<Self> {
        Ok(read_json_opt(&path(paths))?.unwrap_or_default())
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        write_json(&path(paths), self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_services_are_valid() {
        for k in KNOWN {
            for h in k.hosts {
                h.parse::<NamePattern>().unwrap();
            }
            assert_eq!(known(k.name).unwrap().env, k.env);
        }
        assert_ne!(placeholder("x"), placeholder("x"));
    }

    #[test]
    fn stored_format() {
        let old = r#"{"env":"E","hosts":["a.com"],"placeholder":"p","value":"v"}"#;
        let s: Secret = serde_json::from_str(old).unwrap();
        assert_eq!((s.info.env.as_str(), s.value.as_str(), s.info.headers.len()), ("E", "v", 0));
        assert_eq!(serde_json::to_string(&s).unwrap(), old);
        assert!(!serde_json::to_string(&s.info).unwrap().contains("value"));
    }

    #[test]
    fn headers() {
        assert_eq!(parse_header("X-My-Key").unwrap(), "x-my-key");
        for bad in ["", "a b", "Host", "Access-Control-Request-Headers", "Proxy-Authorization"] {
            assert!(parse_header(bad).is_err(), "{bad}");
        }
    }
}
