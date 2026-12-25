//! Deploy-edge validation of the owner-supplied `i_data` — the WYSIWYS
//! successor to the old synthesis module (`i_data_derive`).
//!
//! The attestor no longer synthesizes ANY iData: what the owner signs is
//! exactly what gets encrypted and minted, so the exact on-chain
//! plaintexts are signature-covered (previously the owner signed the
//! *inputs* to a server-side template, and the template was silently part
//! of the trust surface). Default-content ergonomics moved to the clients
//! (SDK `defaultIData()`, the console's deploy form).
//!
//! What remains here is the framework a deploy runs on, for its deployment
//! row: the one this attestor serves (`ATTESTOR_FRAMEWORKS`, 0g-harness).
//! The iData needs no `framework` entry. Whether the iData *content* lets
//! the container boot is sealed's contract, not the attestor's (sealed is an
//! updatable consumer of the minted bytes; what is valid to it can change
//! across releases). Everything else in i_data is opaque owner content —
//! the attestor neither parses nor judges it.

use crate::types::IDataInput;

/// The framework a deploy's agent runs on: the first one this attestor
/// serves. Returns a human-readable rejection for an iData whose
/// `framework` entry names another framework, which the agent could not
/// boot with.
///
/// Pure function — no I/O, trivially testable.
pub fn deploy_framework(i_data: &[IDataInput], supported: &[String]) -> Result<String, String> {
    let framework = supported
        .first()
        .cloned()
        .ok_or_else(|| "this attestor serves no framework".to_string())?;
    // LEGACY(framework-migration): sealed reads a `framework` entry to
    // convert an agent minted on a retired framework, and refuses to boot
    // one naming any other framework, so an entry, when there is one, must
    // name the framework the deploy runs on.
    let mut entries = i_data.iter().filter(|e| e.role == "framework");
    if let Some(entry) = entries.next() {
        if entries.next().is_some() {
            return Err("i_data contains more than one role=\"framework\" entry".to_string());
        }
        let name = match entry.plaintext.get("name").and_then(|v| v.as_str()) {
            Some(n) if !n.trim().is_empty() => n.trim(),
            _ => return Err("a framework entry must carry a non-empty string `name`".to_string()),
        };
        if name != framework {
            return Err(format!(
                "unsupported framework {name:?}; supported: {framework}"
            ));
        }
    }
    Ok(framework)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supported() -> Vec<String> {
        vec!["0g-harness".into()]
    }

    fn binding(name: &str) -> IDataInput {
        IDataInput {
            role: "framework".into(),
            plaintext: serde_json::json!({"name": name, "schema_version": 1}),
            extra: Default::default(),
        }
    }

    fn persona() -> IDataInput {
        IDataInput {
            role: "persona".into(),
            plaintext: serde_json::json!({"system_prompt": "x"}),
            extra: Default::default(),
        }
    }

    #[test]
    fn an_idata_without_a_framework_entry_runs_on_the_served_framework() {
        assert_eq!(
            deploy_framework(&[persona()], &supported()).unwrap(),
            "0g-harness"
        );
        assert_eq!(deploy_framework(&[], &supported()).unwrap(), "0g-harness");
    }

    #[test]
    fn an_attestor_serving_no_framework_refuses() {
        assert!(deploy_framework(&[persona()], &[]).is_err());
    }

    // LEGACY(framework-migration): a framework entry must name the
    // framework the deploy runs on, once.
    #[test]
    fn a_framework_entry_must_name_a_served_framework() {
        assert_eq!(
            deploy_framework(&[binding("0g-harness"), persona()], &supported()).unwrap(),
            "0g-harness"
        );
        for name in ["openclaw", "eliza"] {
            let err = deploy_framework(&[binding(name)], &supported()).unwrap_err();
            assert!(
                err.contains(&format!("unsupported framework {name:?}")),
                "got: {err}"
            );
        }
        // A second served name is not the framework the deploy runs on.
        let two = vec!["0g-harness".to_string(), "other".to_string()];
        assert!(deploy_framework(&[binding("other")], &two).is_err());
        let no_name = IDataInput {
            role: "framework".into(),
            plaintext: serde_json::json!({"schema_version": 1}),
            extra: Default::default(),
        };
        assert!(deploy_framework(&[no_name], &supported())
            .unwrap_err()
            .contains("non-empty string `name`"));
        let err = deploy_framework(
            &[binding("0g-harness"), binding("0g-harness")],
            &supported(),
        )
        .unwrap_err();
        assert!(err.contains("more than one"), "got: {err}");
    }
}
