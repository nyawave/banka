use std::{fmt, str::FromStr};

use crate::Digest;

const DOCKER_HUB: &str = "docker.io";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid image reference {reference:?}: {reason}")]
pub struct ParseReferenceError {
    reference: String,
    reason: String,
}

impl Reference {
    pub fn registry(&self) -> &str {
        &self.registry
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    pub fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref()
    }

    pub(crate) fn mirrors(&self) -> Vec<Reference> {
        const OFFICIAL: [(&str, &str); 3] =
            [("public.ecr.aws", "docker/library/"), ("mirror.gcr.io", "library/"), (DOCKER_HUB, "library/")];
        let name = OFFICIAL.iter().find_map(|(registry, prefix)| {
            self.repository.strip_prefix(prefix).filter(|_| self.registry == *registry)
        });
        let Some(name) = name else { return Vec::new() };
        let others = OFFICIAL.iter().filter(|(registry, _)| self.registry != *registry);
        others
            .map(|(registry, prefix)| Reference {
                registry: registry.to_string(),
                repository: format!("{prefix}{name}"),
                ..self.clone()
            })
            .collect()
    }

    pub(crate) fn api_host(&self) -> &str {
        if self.registry == DOCKER_HUB { "registry-1.docker.io" } else { &self.registry }
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

impl FromStr for Reference {
    type Err = ParseReferenceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let fail = |reason: String| ParseReferenceError { reference: s.chars().take(300).collect(), reason };
        let (rest, digest) = match s.split_once('@') {
            Some((rest, d)) => (rest, Some(d.parse::<Digest>().map_err(|e| fail(e.to_string()))?)),
            None => (s, None),
        };
        let (registry, path) = match rest.split_once('/') {
            Some((first, path))
                if first.contains(['.', ':'])
                    || first == "localhost"
                    || first.contains(|c: char| c.is_ascii_uppercase()) =>
            {
                (first, path)
            }
            _ => (DOCKER_HUB, rest),
        };
        let (path, tag) = match path.rsplit_once(':') {
            Some((path, tag)) => (path, Some(tag)),
            None => (path, None),
        };
        if !valid_registry(registry) {
            return Err(fail(format!("invalid registry name {registry:?}")));
        }
        let registry = match registry {
            "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB.to_owned(),
            other => other.to_ascii_lowercase(),
        };
        if path.is_empty() {
            return Err(fail("the repository name is missing".into()));
        }
        if let Some(bad) = path.split('/').find(|c| !valid_component(c)) {
            return Err(fail(format!(
                "invalid repository component {bad:?}, use lowercase letters, digits and separators"
            )));
        }
        let repository = if registry == DOCKER_HUB && !path.contains('/') {
            format!("library/{path}")
        } else {
            path.to_owned()
        };
        if repository.len() > 255 {
            return Err(fail("the repository name exceeds 255 characters".into()));
        }
        if let Some(tag) = tag
            && !valid_tag(tag)
        {
            return Err(fail(format!("invalid tag {tag:?}")));
        }
        let tag = match (tag, digest) {
            (Some(tag), _) => Some(tag.to_owned()),
            (None, Some(_)) => None,
            (None, None) => Some("latest".to_owned()),
        };
        Ok(Self { registry, repository, tag, digest })
    }
}

fn valid_registry(s: &str) -> bool {
    let (host, port) = match s.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((addr, port)) if addr.parse::<std::net::Ipv6Addr>().is_ok() => {
                ("", port.strip_prefix(':').or(port.is_empty().then_some("0")))
            }
            _ => return false,
        },
        None => match s.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (s, Some("0")),
        },
    };
    let Some(port) = port else { return false };
    port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
        && (s.starts_with('[')
            || host.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

fn valid_component(s: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let b = s.as_bytes();
    let (Some(&first), Some(&last)) = (b.first(), b.last()) else {
        return false;
    };
    alnum(first)
        && alnum(last)
        && s.split(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            .all(|sep| matches!(sep, "" | "." | "_" | "__") || sep.bytes().all(|b| b == b'-'))
}

fn valid_tag(s: &str) -> bool {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    s.len() <= 128
        && s.bytes().next().is_some_and(word)
        && s.bytes().all(|b| word(b) || b == b'.' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrors_of_official_images() {
        let mirrors = |s: &str| {
            let r: Reference = s.parse().unwrap();
            r.mirrors().iter().map(|r| r.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(
            mirrors("public.ecr.aws/docker/library/debian:trixie"),
            ["mirror.gcr.io/library/debian:trixie", "docker.io/library/debian:trixie"]
        );
        assert_eq!(
            mirrors("node:22"),
            ["public.ecr.aws/docker/library/node:22", "mirror.gcr.io/library/node:22"]
        );
        for other in ["someone/app", "public.ecr.aws/x/library/app", "ghcr.io/library/debian"] {
            assert!(mirrors(other).is_empty(), "{other}");
        }
    }

    #[test]
    fn canonical_forms() {
        let d = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for (input, want) in [
            ("debian", "docker.io/library/debian:latest"),
            ("debian:trixie", "docker.io/library/debian:trixie"),
            ("docker.io/debian:12", "docker.io/library/debian:12"),
            ("index.docker.io/a/b", "docker.io/a/b:latest"),
            ("user/app", "docker.io/user/app:latest"),
            ("docker.io/library/debian:trixie", "docker.io/library/debian:trixie"),
            ("localhost/x", "localhost/x:latest"),
            ("localhost:5000/x/y:1", "localhost:5000/x/y:1"),
            ("[::1]:5000/x", "[::1]:5000/x:latest"),
            ("GHCR.io/x/y", "ghcr.io/x/y:latest"),
            ("public.ecr.aws/docker/library/alpine", "public.ecr.aws/docker/library/alpine:latest"),
            (&format!("ghcr.io/x/y@{d}"), &format!("ghcr.io/x/y@{d}")),
            (&format!("ghcr.io/x/y:v1@{d}"), &format!("ghcr.io/x/y:v1@{d}")),
            ("a__b/c--d.e", "docker.io/a__b/c--d.e:latest"),
        ] {
            let r: Reference = input.parse().unwrap();
            assert_eq!(r.to_string(), want);
            assert_eq!(want.parse::<Reference>().unwrap(), r);
        }
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            ":tag",
            "Debian",
            "debian:",
            "debian:a b",
            "debian@sha256:12",
            "debian@md5:00",
            "a//b",
            "a/../b",
            "a/.b",
            "ghcr.io/",
            "ghcr.io:x/a",
            "ghcr.io:99999/a",
            "-x.io/a",
            "a___b",
            "http://x.io/a",
            "x.io/a?b",
            "[::1/x",
        ] {
            assert!(bad.parse::<Reference>().is_err(), "{bad:?}");
        }
    }
}
