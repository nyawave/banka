use std::fmt;

use serde::Deserialize;

use super::RegistryError;
use crate::Digest;

pub(crate) const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: String,
}

impl Platform {
    pub fn host() -> Self {
        let (architecture, variant) = match std::env::consts::ARCH {
            "x86_64" => ("amd64", ""),
            "aarch64" => ("arm64", ""),
            "x86" => ("386", ""),
            "arm" => ("arm", "v7"),
            "powerpc64" if cfg!(target_endian = "little") => ("ppc64le", ""),
            "loongarch64" => ("loong64", ""),
            other => (other, ""),
        };
        Self { os: "linux".into(), architecture: architecture.into(), variant: variant.into() }
    }

    fn rank(&self, p: &PlatformJson) -> Option<u32> {
        if p.os != self.os || p.architecture != self.architecture {
            return None;
        }
        let level = |v: &str| v.trim_start_matches('v').parse::<u32>().ok();
        let baseline = |arch: &str| match arch {
            "arm64" => 8,
            "arm" => 7,
            _ => 1,
        };
        let want = if self.variant.is_empty() { baseline(&self.architecture) } else { level(&self.variant)? };
        let have = match p.variant.as_deref().unwrap_or("") {
            "" => return Some(if self.variant.is_empty() { 0 } else { 1 }),
            v => level(v)?,
        };
        want.checked_sub(have).map(|d| if d == 0 { 0 } else { 1 + d })
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if !self.variant.is_empty() {
            write!(f, "/{}", self.variant)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
struct PlatformJson {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    variant: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Descriptor {
    #[serde(default, rename = "mediaType")]
    pub media_type: String,
    pub digest: Digest,
    pub size: u64,
    #[serde(default)]
    platform: Option<PlatformJson>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct RawManifest {
    #[serde(default, rename = "schemaVersion")]
    schema_version: u32,
    manifests: Option<Vec<Descriptor>>,
    config: Option<Descriptor>,
    layers: Option<Vec<Descriptor>>,
}

pub(crate) enum AnyManifest {
    Index(Vec<Descriptor>),
    Image(Manifest),
}

impl AnyManifest {
    pub(crate) fn parse(body: &[u8]) -> Result<Self, RegistryError> {
        let raw: RawManifest = serde_json::from_slice(body)
            .map_err(|e| RegistryError::Protocol(format!("malformed manifest: {e}")))?;
        match raw {
            RawManifest { manifests: Some(m), .. } => Ok(Self::Index(m)),
            RawManifest { config: Some(config), layers: Some(layers), .. } => {
                Ok(Self::Image(Manifest { config, layers }))
            }
            RawManifest { schema_version: 1, .. } => Err(RegistryError::Unsupported(
                "the registry only offers the obsolete Docker schema 1 manifest".into(),
            )),
            _ => Err(RegistryError::Protocol("the manifest is neither an image nor an index".into())),
        }
    }
}

pub(crate) fn select<'a>(
    entries: &'a [Descriptor],
    platform: &Platform,
) -> Result<&'a Descriptor, RegistryError> {
    let ranked = entries.iter().filter_map(|d| {
        let rank = match &d.platform {
            Some(p) => platform.rank(p)?,
            None if entries.len() == 1 => 0,
            None => return None,
        };
        Some((rank, d))
    });
    ranked.min_by_key(|(rank, _)| *rank).map(|(_, d)| d).ok_or_else(|| {
        let mut available: Vec<String> = entries
            .iter()
            .filter_map(|d| d.platform.as_ref())
            .filter(|p| p.os != "unknown")
            .map(|p| match &p.variant {
                Some(v) => format!("{}/{}/{v}", p.os, p.architecture),
                None => format!("{}/{}", p.os, p.architecture),
            })
            .collect();
        available.dedup();
        RegistryError::NoMatchingPlatform { wanted: platform.to_string(), available: available.join(", ") }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(platforms: &[(&str, &str, Option<&str>)]) -> Vec<Descriptor> {
        platforms
            .iter()
            .enumerate()
            .map(|(i, (os, arch, variant))| Descriptor {
                media_type: String::new(),
                digest: Digest::of(&[i as u8]),
                size: i as u64,
                platform: Some(PlatformJson {
                    os: (*os).into(),
                    architecture: (*arch).into(),
                    variant: variant.map(Into::into),
                }),
            })
            .collect()
    }

    fn platform(arch: &str, variant: &str) -> Platform {
        Platform { os: "linux".into(), architecture: arch.into(), variant: variant.into() }
    }

    #[test]
    fn selection() {
        let i = index(&[
            ("unknown", "unknown", None),
            ("windows", "amd64", None),
            ("linux", "amd64", Some("v3")),
            ("linux", "amd64", None),
            ("linux", "arm", Some("v5")),
            ("linux", "arm", Some("v7")),
            ("linux", "arm64", Some("v8")),
        ]);
        let pick = |arch, variant| select(&i, &platform(arch, variant)).map(|d| d.size);
        assert_eq!(pick("amd64", "").unwrap(), 3);
        assert_eq!(pick("amd64", "v3").unwrap(), 2);
        assert_eq!(pick("arm64", "").unwrap(), 6);
        assert_eq!(pick("arm", "v7").unwrap(), 5);
        assert_eq!(pick("arm", "v6").unwrap(), 4);
        let err = pick("s390x", "").unwrap_err().to_string();
        assert!(err.contains("linux/s390x") && err.contains("linux/arm/v7"));
        assert!(!err.contains("unknown"));
        let i = index(&[("linux", "amd64", Some("v3"))]);
        assert!(select(&i, &platform("amd64", "")).is_err());
    }

    #[test]
    fn manifest_kinds() {
        assert!(matches!(
            AnyManifest::parse(br#"{"schemaVersion":1,"fsLayers":[]}"#),
            Err(RegistryError::Unsupported(_))
        ));
        assert!(AnyManifest::parse(b"{}").is_err());
        assert!(AnyManifest::parse(b"<html>").is_err());
    }
}
