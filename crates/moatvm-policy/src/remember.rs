//! Adding a rule to a `moat.toml` that a person has written.

use std::fmt::Write;

use crate::{Action, Error, HostName, HostPattern, Mode, Policy, Rule};

impl Rule {
    /// What a yes of the user to a destination means as a rule. It is only for encrypted ones: a rule with `http` holds
    /// for both, and the user was asked about one.
    pub fn allowing(host: &HostName, only_reading: bool) -> Self {
        Self {
            host: HostPattern::Exact(host.clone()),
            methods: only_reading.then(|| ["GET", "HEAD"].map(str::to_owned).to_vec()),
            path: None,
            http: false,
            action: Action::Allow,
            upload: None,
        }
    }
}

/// Returns `text`, a policy file, with `rule` as its last one. `comment` is one line for the reader of the file.
///
/// What was in the file stays as it was written. The result is read again and has to be the same policy and the rule;
/// otherwise this fails, for example if the file has its rules in another form of TOML that nothing can be appended to.
pub fn with_rule(text: &str, rule: &Rule, comment: &str) -> Result<String, Error> {
    let mut want = Policy::from_toml(text, Mode::Deny)?;
    want.rules.push(rule.clone());

    let mut out = text.to_owned();
    if !out.is_empty() {
        out.push_str(if out.ends_with('\n') { "\n" } else { "\n\n" });
    }
    let comment: String = comment.chars().filter(|c| !c.is_control()).collect();
    // Names of hosts and methods need no escapes in a string of TOML.
    let _ = write!(out, "# {comment}\n[[network.rule]]\nhost = \"{}\"\n", rule.host);
    if let Some(methods) = &rule.methods {
        let _ = writeln!(out, "methods = [\"{}\"]", methods.join("\", \""));
    }
    out.push_str("action = \"allow\"\n");

    if Policy::from_toml(&out, Mode::Deny)? == want {
        Ok(out)
    } else {
        Err(Error::NotAppended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limit;

    fn rule(only_reading: bool) -> Rule {
        Rule::allowing(&HostName::parse("docs.rs").expect("host"), only_reading)
    }

    #[test]
    fn a_rule_is_added_and_the_rest_stays() {
        let read = "# From a session\n[[network.rule]]\nhost = \"docs.rs\"\nmethods = [\"GET\", \"HEAD\"]\naction = \"allow\"\n";
        let send = "# From a session\n[[network.rule]]\nhost = \"docs.rs\"\naction = \"allow\"\n";
        let file = "# Ours\n[network]\npresets = [ \"npm\" ]  # packages\n";
        for (text, rule, want) in [
            ("", rule(true), read.to_owned()),
            (file, rule(true), format!("{file}\n{read}")),
            (file.trim_end(), rule(false), format!("{file}\n{send}")),
            // Below another table.
            (
                "[network.upload]\nnpm = \"1 MB\"\n",
                rule(true),
                format!("[network.upload]\nnpm = \"1 MB\"\n\n{read}"),
            ),
            (read, rule(false), format!("{read}\n{send}")),
        ] {
            assert_eq!(with_rule(text, &rule, "From a session").expect(text), want);
        }
        let comment = with_rule("", &rule(true), "a\n[network]\r\nmode = \"allow\"").expect("one line");
        assert!(comment.starts_with("# a[network]mode = \"allow\"\n"), "{comment}");
    }

    #[test]
    fn a_file_that_cannot_take_it_is_left_alone() {
        for text in [
            // Broken, or in a form that no table can be appended to.
            "[network",
            "[network]\nmode = \"off\"",
            "[network]\nrule = [{ host = \"a.example\", action = \"deny\" }]\n",
            "network = { presets = [\"npm\"] }\n",
            "[network]\npresets = [\"npm\"]\nx = \"\"\"",
        ] {
            assert!(with_rule(text, &rule(true), "x").is_err(), "{text:?}");
        }
        // Something that would not be written must not get lost.
        for rule in [
            Rule {
                action: Action::Deny,
                ..rule(true)
            },
            Rule {
                http: true,
                ..rule(true)
            },
            Rule {
                upload: Some(Limit::None),
                ..rule(true)
            },
            Rule {
                path: crate::PathPattern::parse("/a"),
                ..rule(true)
            },
        ] {
            assert!(matches!(with_rule("", &rule, "x"), Err(Error::NotAppended)), "{rule:?}");
        }
    }
}
