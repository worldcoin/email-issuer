use crate::{config::non_empty_env, requests::Category};
use anyhow::{Context, ensure};
use email_poc_runtime::{
    CATEGORY_BOTH, CATEGORY_SCHOOL, CATEGORY_WORK, is_consumer_gmail_domain, is_valid_domain,
};
use serde::Deserialize;
use std::{collections::HashMap, path::Path};

#[derive(Clone, Debug)]
struct AllowlistEntry {
    hd: Option<String>,
    organization: Option<String>,
}

type DomainIndex = HashMap<String, Vec<AllowlistEntry>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedOrganization {
    pub category: Category,
    pub category_mask: u8,
    pub organization: Option<String>,
}

/// Separate Work and School allowlists; the global allowlist is strictly their union (`work ∪ school`).
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    work: DomainIndex,
    school: DomainIndex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    domain: String,
    #[serde(default)]
    hd: Option<String>,
    #[serde(default)]
    organization: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowlist {
    #[serde(default)]
    work: Vec<RawEntry>,
    #[serde(default)]
    school: Vec<RawEntry>,
}

impl Allowlist {
    pub fn from_env() -> anyhow::Result<Self> {
        let path = non_empty_env("ALLOWLIST_PATH");
        let raw_json = non_empty_env("ALLOWLIST_JSON");
        let csv_work = non_empty_env("ALLOWLIST_WORK");
        let csv_school = non_empty_env("ALLOWLIST_SCHOOL");

        let sources = usize::from(path.is_some())
            + usize::from(raw_json.is_some())
            + usize::from(csv_work.is_some() || csv_school.is_some());
        ensure!(
            sources <= 1,
            "Configure only one of ALLOWLIST_PATH, ALLOWLIST_JSON, or ALLOWLIST_WORK/ALLOWLIST_SCHOOL"
        );

        if let Some(path) = path {
            let raw = std::fs::read_to_string(Path::new(&path))
                .with_context(|| format!("Cannot read ALLOWLIST_PATH: {path}"))?;
            return Self::from_json(&raw);
        }
        if let Some(raw_json) = raw_json {
            return Self::from_json(&raw_json);
        }
        Ok(Self {
            work: parse_csv_index(csv_work.as_deref())?,
            school: parse_csv_index(csv_school.as_deref())?,
        })
    }

    pub fn from_json(raw: &str) -> anyhow::Result<Self> {
        let parsed: RawAllowlist =
            serde_json::from_str(raw).context("Invalid allowlist JSON format")?;
        Ok(Self {
            work: build_index(parsed.work)?,
            school: build_index(parsed.school)?,
        })
    }

    pub fn from_domains(work_domains: &[&str], school_domains: &[&str]) -> anyhow::Result<Self> {
        Ok(Self {
            work: build_domain_index(work_domains.iter().copied())?,
            school: build_domain_index(school_domains.iter().copied())?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.work.is_empty() && self.school.is_empty()
    }

    /// Resolves a verified Workspace `(domain, hd)` against the `work` and `school` allowlists.
    ///
    /// Single-list matches auto-route regardless of `preferred`; dual-list matches honor
    /// `preferred` (defaulting to `Category::Work`) with `category_mask = 3`.
    pub fn resolve(
        &self,
        domain: &str,
        raw_hd: &str,
        preferred: Option<Category>,
    ) -> Option<ResolvedOrganization> {
        if is_consumer_gmail_domain(domain) || raw_hd.is_empty() {
            return None;
        }
        let hd = raw_hd.to_ascii_lowercase();
        match (
            find_match(&self.work, domain, &hd),
            find_match(&self.school, domain, &hd),
        ) {
            (Some(work), Some(school)) => {
                let category = preferred.unwrap_or(Category::Work);
                let (primary, fallback) = match category {
                    Category::Work => (work, school),
                    Category::School => (school, work),
                };
                Some(ResolvedOrganization {
                    category,
                    category_mask: CATEGORY_BOTH,
                    organization: primary
                        .organization
                        .clone()
                        .or_else(|| fallback.organization.clone()),
                })
            }
            (Some(work), None) => Some(ResolvedOrganization {
                category: Category::Work,
                category_mask: CATEGORY_WORK,
                organization: work.organization.clone(),
            }),
            (None, Some(school)) => Some(ResolvedOrganization {
                category: Category::School,
                category_mask: CATEGORY_SCHOOL,
                organization: school.organization.clone(),
            }),
            (None, None) => None,
        }
    }
}

fn find_match<'a>(index: &'a DomainIndex, domain: &str, hd: &str) -> Option<&'a AllowlistEntry> {
    index
        .get(domain)?
        .iter()
        .find(|entry| entry.hd.as_deref().is_none_or(|expected| expected == hd))
}

fn parse_csv_index(raw: Option<&str>) -> anyhow::Result<DomainIndex> {
    let items = raw
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty());
    build_domain_index(items)
}

fn build_domain_index<'a>(
    domains: impl IntoIterator<Item = &'a str>,
) -> anyhow::Result<DomainIndex> {
    build_index(domains.into_iter().map(|domain| RawEntry {
        domain: domain.to_owned(),
        hd: None,
        organization: None,
    }))
}

fn build_index(entries: impl IntoIterator<Item = RawEntry>) -> anyhow::Result<DomainIndex> {
    let mut index = DomainIndex::new();
    for raw in entries {
        let domain = raw.domain.trim().to_ascii_lowercase();
        ensure!(
            is_valid_domain(&domain),
            "Invalid allowlist domain: {}",
            raw.domain
        );
        ensure!(
            !is_consumer_gmail_domain(&domain),
            "Consumer Gmail domains cannot be allowlisted: {domain}"
        );
        let hd = raw
            .hd
            .map(|value| {
                let normalized = value.trim().to_ascii_lowercase();
                ensure!(
                    is_valid_domain(&normalized),
                    "Invalid allowlist hd value for {domain}"
                );
                Ok(normalized)
            })
            .transpose()?;
        let organization = raw
            .organization
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        index
            .entry(domain)
            .or_default()
            .push(AllowlistEntry { hd, organization });
    }
    Ok(index)
}
