//! Core domain types for Brigalow. No I/O lives in this crate.
//!
//! See `docs/architecture.md` for how the modules fit together.

pub mod approvals;
pub mod audit;
pub mod keys;
pub mod policy;
pub mod rbac;
pub mod windows;

/// True for a non-empty human-readable label of at most `max_chars` characters with no control
/// or bidirectional-formatting characters.
///
/// Labels such as artifact, project and release-window names are shown to approvers (threat T6
/// in `docs/threat-model.md`). NUL cannot be stored in a Postgres text column (it surfaced as a
/// server error), and newlines or bidi overrides (for example U+202E) can make a name render
/// as something it is not.
pub fn valid_label(label: &str, max_chars: usize) -> bool {
    !label.is_empty()
        && label.chars().count() <= max_chars
        && !label.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}')
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
        })
}

/// What a signing policy or key is for. Release keys must never be used by
/// test policies (see threat T7 in `docs/threat-model.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Test,
    Release,
}

/// Returns true when a key with `key` purpose may be bound to a policy with
/// `policy` purpose.
pub fn purpose_compatible(key: Purpose, policy: Purpose) -> bool {
    key == policy
}

/// How far a certificate chain is trusted, as configured by the operator.
/// Brigalow never decides on its own that something is publicly trusted
/// (see `docs/decisions/0003-trust-tiers.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Lab,
    Private,
    Untrusted,
    #[serde(rename = "external-ca")]
    ExternalCa,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_key_cannot_bind_to_test_policy() {
        assert!(!purpose_compatible(Purpose::Release, Purpose::Test));
        assert!(!purpose_compatible(Purpose::Test, Purpose::Release));
        assert!(purpose_compatible(Purpose::Release, Purpose::Release));
    }

    #[test]
    fn labels_refuse_control_and_bidi_characters() {
        for good in ["app.tar.gz", "Release 2026-11", "café-build ✓", "名前"] {
            assert!(valid_label(good, 200), "{good:?}");
        }
        for bad in [
            "",
            "a\0b",
            "a\nb",
            "tab\there",
            "del\u{7f}",
            "c1\u{85}",
            "evil\u{202e}txt.exe",
            "\u{2066}isolate",
            "mark\u{200f}",
        ] {
            assert!(!valid_label(bad, 200), "{bad:?} accepted");
        }
        assert!(valid_label(&"é".repeat(200), 200));
        assert!(!valid_label(&"é".repeat(201), 200));
    }
}

pub mod gates;
