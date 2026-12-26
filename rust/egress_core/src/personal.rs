//! Optional detection of direct identifiers in individual, decoded text values.
//! Hosts opt in. Adding these patterns does not change existing mount policies.
use crate::{Classification, Confidence, EgressClassifier, EgressRequest, Finding, FindingKind};
use regex::Regex;
use std::sync::LazyLock;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)[a-z0-9.!#$%&'*+/=?^_{}|~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}\b")
        .expect("static email pattern")
});
static HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:[a-z]:[\\/]+users[\\/]+|/(?:home|users)/)([^\\/\r\n\t"'<>:]+)"#)
        .expect("static home path pattern")
});

/// Direct email addresses and home directory components.
/// These are hints, not a complete enumeration of personal information.
pub struct PersonalIdentifiers;

impl EgressClassifier for PersonalIdentifiers {
    fn name(&self) -> &'static str {
        "personal-identifiers"
    }

    fn classify(&self, req: &EgressRequest<'_>) -> Result<Classification, String> {
        let text = std::str::from_utf8(req.content).map_err(|_| "expected UTF-8 text")?;
        let mut out = Classification::clean();
        let mut append = |tag: &str, m: regex::Match<'_>| {
            out.findings.push(Finding {
                kind: FindingKind::Other(tag.to_owned()),
                span: m.range(),
                confidence: Confidence::Probable,
            });
        };
        for m in EMAIL.find_iter(text) {
            append("EMAIL", m);
        }
        for m in HOME.captures_iter(text).filter_map(|c| c.get(1)) {
            if !matches!(m.as_str(), "." | ".." | "~" | "[REDACTED:HOME]") {
                append("HOME", m);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact;

    fn clean(s: &str) -> String {
        let req = EgressRequest {
            path: "",
            agent_id: "",
            zone_id: "",
            content: s.as_bytes(),
        };
        let c = PersonalIdentifiers.classify(&req).unwrap();
        let refs = c.findings.iter().collect::<Vec<_>>();
        String::from_utf8(redact(req.content, &refs).unwrap().content).unwrap()
    }
    #[test]
    fn preserves_utf8_surroundings_and_relative_paths() {
        assert_eq!(clean("目录 /Users/阿明/work C:\\Users\\Test User\\dev /home/ada/git ./src"),"目录 /Users/[REDACTED:HOME]/work C:\\Users\\[REDACTED:HOME]\\dev /home/[REDACTED:HOME]/git ./src");
    }
    #[test]
    fn targets_addresses_without_redacting_packages_or_handles() {
        assert_eq!(
            clean("请联系 a.b+demo@example.org, @scope/pkg @example"),
            "请联系 [REDACTED:EMAIL], @scope/pkg @example"
        );
    }
}
