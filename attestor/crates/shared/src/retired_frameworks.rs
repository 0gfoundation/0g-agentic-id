//! LEGACY(framework-migration): openclaw, hermes and prime-agent are retired;
//! every agent runs on 0g-harness. An agent bound to a retired framework is
//! converted by sealed at its first boot on the 0g-harness image
//! (sealed/internal/framework/harness/legacy), which happens at the next
//! create of its sandbox (a reset, or a first start). Until then its
//! deployment row names the framework its running container has; the create
//! records 0g-harness (`/reset` and `/start` carry the framework; a `/retry`
//! that creates a fresh container records it in the worker).
//!
//! Once no agent on any chain is bound to a retired framework, delete this
//! module and every `LEGACY(framework-migration)` mark
//! (`git grep -n 'LEGACY(framework-migration)'`).

/// The retired frameworks.
pub const RETIRED: [&str; 3] = ["openclaw", "hermes", "prime-agent"];

/// The framework their agents are converted to.
pub const SUCCESSOR: &str = "0g-harness";

pub fn is_retired(name: &str) -> bool {
    RETIRED.contains(&name)
}

/// The framework a new sandbox of an agent recorded as `framework` runs:
/// 0g-harness for a retired framework, `framework` otherwise.
pub fn created_on(framework: Option<&str>) -> Option<&str> {
    match framework {
        Some(name) if is_retired(name) => Some(SUCCESSOR),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_frameworks_are_created_on_0g_harness() {
        for name in RETIRED {
            assert_eq!(created_on(Some(name)), Some(SUCCESSOR));
        }
        assert_eq!(created_on(Some("0g-harness")), Some("0g-harness"));
        assert_eq!(created_on(Some("future")), Some("future"));
        assert_eq!(created_on(None), None);
        assert!(!is_retired("0g-harness") && !is_retired("dsh"));
    }
}
