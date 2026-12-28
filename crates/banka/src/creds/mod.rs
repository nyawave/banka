pub mod broker;
pub mod helper;
pub mod secrets;
pub mod store;

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Claude,
    Codex,
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        })
    }
}

impl Provider {
    pub const ALL: [Self; 2] = [Self::Claude, Self::Codex];

    pub fn api_hosts(self) -> &'static [&'static str] {
        match self {
            Self::Claude => &["api.anthropic.com", "mcp-proxy.anthropic.com"],
            Self::Codex => &["chatgpt.com"],
        }
    }

    pub fn token_host(self) -> &'static str {
        match self {
            Self::Claude => "platform.claude.com",
            Self::Codex => "auth.openai.com",
        }
    }

    pub fn is_at(self, host: &str) -> bool {
        self.api_hosts().contains(&host)
            || self.token_host() == host
            || (self == Self::Claude && host == "console.anthropic.com")
    }

    pub fn token_path(self) -> &'static str {
        match self {
            Self::Claude => "/v1/oauth/token",
            Self::Codex => "/oauth/token",
        }
    }

    pub fn revoke_path(self) -> &'static str {
        match self {
            Self::Claude => "/v1/oauth/token/revoke",
            Self::Codex => "/oauth/revoke",
        }
    }

    pub fn client_id(self) -> &'static str {
        match self {
            Self::Claude => "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
            Self::Codex => "app_EMoamEEZ73f0CkXaXp7hrann",
        }
    }
}
