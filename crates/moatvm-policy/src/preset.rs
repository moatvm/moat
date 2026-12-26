//! The presets: what reading looks like at a service, maintained with Moat.

use std::fmt;

/// A set of rules for one service, named in the `presets` of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// The Anthropic API with the session's own key.
    Anthropic,
    /// The Anthropic API and the sign-in with a Claude subscription, done by the user inside the VM. Moat does not
    /// look at the credentials of these requests, so nothing stops an agent from using another account.
    AnthropicSubscription,
    /// Reading packages from the npm registry.
    Npm,
    /// Cloning and fetching repositories, downloading releases and raw files, reading the API.
    GithubRead,
}

impl Preset {
    pub const ALL: [Self; 4] = [
        Self::Anthropic,
        Self::AnthropicSubscription,
        Self::Npm,
        Self::GithubRead,
    ];

    /// The name in a policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::AnthropicSubscription => "anthropic:subscription",
            Self::Npm => "npm",
            Self::GithubRead => "github-read",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.name() == name)
    }

    /// The hosts the preset is about.
    pub const fn hosts(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &["api.anthropic.com"],
            Self::AnthropicSubscription => &["api.anthropic.com", "platform.claude.com"],
            Self::Npm => &["registry.npmjs.org"],
            Self::GithubRead => &[
                "github.com",
                "api.github.com",
                "codeload.github.com",
                "raw.githubusercontent.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            ],
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostName;

    #[test]
    fn names_and_hosts_are_valid() {
        for preset in Preset::ALL {
            assert_eq!(Preset::parse(preset.name()), Some(preset));
            for host in preset.hosts() {
                let parsed = HostName::parse(host).expect(host);
                assert_eq!(parsed.as_str(), *host, "written in the form it is compared in");
            }
        }
        assert_eq!(Preset::parse("NPM"), None);
    }
}
