use dioxus::prelude::*;
use ghostkey_common::{ExportedGhostKey, GhostKeyInfo, GhostkeyRequest, GhostkeyResponse};

use super::toast::{self, ToastKind};
use crate::api;

/// Extract the certificate and signing key PEM blocks from a combined paste.
///
/// The freenet.org success page delivers both blocks in a single textarea
/// (and single `.pem` download), concatenated with a blank line between
/// them (`${cert}\n\n${sk}`). Today the labels are
/// `GHOSTKEY_CERTIFICATE_V1` and `ED25519_SIGNING_KEY_V1`, but gklib uses
/// auto-generated labels with a `_V<n>` suffix that may bump over time, so
/// we classify by substring rather than by exact label.
///
/// Classification rules (applied in order; more specific substrings first
/// to avoid latent ambiguities like a hypothetical `SIGNED_CERTIFICATE`):
///
/// 1. Label contains `SIGNING_KEY` → signing key
/// 2. Label contains `CERTIFICATE` → certificate
/// 3. Anything else → counted as "extra" and causes the whole paste to be
///    rejected (prevents e.g. a `VERIFYING_KEY` master-key block sneaking
///    past — that belongs in the Advanced section, not the main paste).
///
/// The parser is order-independent and tolerates arbitrary leading/
/// trailing whitespace, blank lines between blocks, and CRLF line endings.
/// It does NOT validate PEM content beyond block framing; the caller
/// (delegate runtime) performs the real cryptographic validation.
///
/// Returns `(certificate_pem, signing_key_pem)` or an error message
/// suitable for display to the user.
pub(crate) fn split_combined_pem(input: &str) -> Result<(String, String), String> {
    let mut cert: Option<String> = None;
    let mut sk: Option<String> = None;
    let mut extras = 0usize;

    let mut rest = input;
    while let Some(begin_start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_start + "-----BEGIN ".len()..];
        let label_end = match after_begin.find("-----") {
            Some(i) => i,
            None => break,
        };
        let label = after_begin[..label_end].trim().to_string();
        // A label containing a newline means a BEGIN line was never
        // terminated with `-----` and another BEGIN appeared later;
        // treat that as malformed rather than inventing a multi-line label.
        if label.contains('\n') || label.contains('\r') {
            return Err("Malformed PEM block: BEGIN line is missing its trailing '-----'".into());
        }
        let end_marker = format!("-----END {label}-----");
        let end_idx = match rest[begin_start..].find(&end_marker) {
            Some(i) => begin_start + i + end_marker.len(),
            None => {
                return Err(format!("Unterminated PEM block: missing {end_marker}"));
            }
        };
        let block = rest[begin_start..end_idx].to_string();
        let upper = label.to_ascii_uppercase();
        // Check SIGNING_KEY before CERTIFICATE so a future label containing
        // both substrings (e.g. a hypothetical signed-certificate variant)
        // is classified by the more specific term.
        if upper.contains("SIGNING_KEY") {
            if sk.is_some() {
                extras += 1;
            } else {
                sk = Some(block);
            }
        } else if upper.contains("CERTIFICATE") {
            if cert.is_some() {
                extras += 1;
            } else {
                cert = Some(block);
            }
        } else {
            extras += 1;
        }
        rest = &rest[end_idx..];
    }

    match (cert, sk) {
        (Some(c), Some(s)) if extras == 0 => Ok((c, s)),
        (Some(_), Some(_)) => Err(
            "Found extra PEM block(s) beyond the expected certificate + signing key. Paste only the Ghost Key text from freenet.org.".into()
        ),
        (None, _) => Err(
            "No certificate PEM block found. The paste should contain a BEGIN/END block whose label contains 'CERTIFICATE' (e.g. GHOSTKEY_CERTIFICATE_V1).".into()
        ),
        (_, None) => Err(
            "No signing key PEM block found. The paste should contain a BEGIN/END block whose label contains 'SIGNING_KEY' (e.g. ED25519_SIGNING_KEY_V1).".into()
        ),
    }
}

/// One identity to hand the delegate.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ImportItem {
    pub certificate_pem: String,
    pub signing_key_pem: String,
    /// The name a vault backup carried. `None` for a freenet.org paste.
    pub label: Option<String>,
}

/// Parse whatever the user gave the Import dialog: the vault's own backup
/// (the JSON that Back up and Export All write, and that the "copy the
/// backup text" fallback shows), or the PEM text from freenet.org.
///
/// The vault tells users to restore from a backup, so the restore path has to
/// accept the file the vault itself produces (ghostkeys#71). Before this, a
/// single-key backup pasted here handed the delegate PEM with literal `\n`
/// escapes, and an Export All file was rejected for extra blocks.
pub(crate) fn parse_import_text(input: &str) -> Result<Vec<ImportItem>, String> {
    // A file saved by Notepad can start with a byte-order mark.
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_backup_json(trimmed);
    }
    let (certificate_pem, signing_key_pem) = split_combined_pem(input)?;
    Ok(vec![ImportItem {
        certificate_pem,
        signing_key_pem,
        label: None,
    }])
}

/// A single `ExportedGhostKey` (Back up) or an array of them (Export All).
fn parse_backup_json(text: &str) -> Result<Vec<ImportItem>, String> {
    let parsed = if text.starts_with('[') {
        serde_json::from_str::<Vec<ExportedGhostKey>>(text)
    } else {
        serde_json::from_str::<ExportedGhostKey>(text).map(|k| vec![k])
    };
    // Report only where it broke. serde's own message can quote the
    // offending value, which here may be a private key.
    let keys = parsed.map_err(|e| {
        format!(
            "This looks like a vault backup, but it could not be read (line {}, column {}). Paste the whole file, from the first {{ or [ to the last }} or ].",
            e.line(),
            e.column()
        )
    })?;
    if keys.is_empty() {
        return Err("This backup contains no identities.".into());
    }
    Ok(keys
        .into_iter()
        .map(|k| ImportItem {
            certificate_pem: k.certificate_pem,
            signing_key_pem: k.signing_key_pem,
            label: k.label.filter(|l| !l.trim().is_empty()),
        })
        .collect())
}

/// Largest file the picker will read. A backup holding hundreds of
/// identities is still well under this; anything bigger is not one.
const MAX_IMPORT_FILE_BYTES: u64 = 1024 * 1024;

/// "1 identity" / "3 identities".
fn identities(n: usize) -> String {
    if n == 1 {
        "1 identity".into()
    } else {
        format!("{n} identities")
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_import_text, split_combined_pem};
    use ghostkey_common::ExportedGhostKey;

    const CERT: &str =
        "-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----";
    const SK: &str =
        "-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----";

    #[test]
    fn parses_cert_then_signing_key() {
        let combined = format!("{CERT}\n\n{SK}\n");
        let (c, s) = split_combined_pem(&combined).unwrap();
        assert_eq!(c, CERT);
        assert_eq!(s, SK);
    }

    #[test]
    fn parses_signing_key_then_cert() {
        let combined = format!("{SK}\n\n{CERT}\n");
        let (c, s) = split_combined_pem(&combined).unwrap();
        assert_eq!(c, CERT);
        assert_eq!(s, SK);
    }

    /// The literal format emitted by donation-success.js:243:
    /// `${armoredCertificate}\n\n${armoredSigningKey}` with no trailing
    /// newline. Locks in the contract with the issuance side.
    #[test]
    fn parses_donation_success_exact_format() {
        let combined = format!("{CERT}\n\n{SK}");
        let (c, s) = split_combined_pem(&combined).unwrap();
        assert_eq!(c, CERT);
        assert_eq!(s, SK);
    }

    /// Windows browsers and many password managers normalise textarea
    /// content to CRLF. The byte-offset-based parser should handle it.
    #[test]
    fn parses_crlf_line_endings() {
        let cert_crlf = CERT.replace('\n', "\r\n");
        let sk_crlf = SK.replace('\n', "\r\n");
        let combined = format!("{cert_crlf}\r\n\r\n{sk_crlf}\r\n");
        let (c, s) = split_combined_pem(&combined).unwrap();
        assert_eq!(c, cert_crlf);
        assert_eq!(s, sk_crlf);
    }

    #[test]
    fn tolerates_whitespace_around_blocks() {
        let combined = format!("   \n{CERT}\n   \n\n{SK}\n\n\n");
        assert!(split_combined_pem(&combined).is_ok());
    }

    /// Single newline between blocks (no blank line separator). Not what
    /// the success page emits, but users may reformat. Should still parse.
    #[test]
    fn tolerates_single_newline_between_blocks() {
        let combined = format!("{CERT}\n{SK}");
        assert!(split_combined_pem(&combined).is_ok());
    }

    #[test]
    fn rejects_missing_signing_key() {
        let err = split_combined_pem(CERT).unwrap_err();
        assert!(err.to_lowercase().contains("signing key"));
    }

    #[test]
    fn rejects_missing_certificate() {
        let err = split_combined_pem(SK).unwrap_err();
        assert!(err.to_lowercase().contains("certificate"));
    }

    /// A master verifying key pasted into the main box is rejected as
    /// an extra block, not silently misclassified.
    #[test]
    fn rejects_verifying_key_as_extra_block() {
        let vk = "-----BEGIN VERIFYING_KEY_V1-----\nCCCC\n-----END VERIFYING_KEY_V1-----";
        let combined = format!("{CERT}\n\n{SK}\n\n{vk}\n");
        let err = split_combined_pem(&combined).unwrap_err();
        assert!(err.to_lowercase().contains("extra"));
    }

    /// A paste of ONLY a verifying key (no cert, no sk) should report
    /// the missing certificate, not silently "extra block".
    #[test]
    fn rejects_verifying_key_only_with_missing_cert_message() {
        let vk = "-----BEGIN VERIFYING_KEY_V1-----\nCCCC\n-----END VERIFYING_KEY_V1-----";
        let err = split_combined_pem(vk).unwrap_err();
        assert!(err.to_lowercase().contains("certificate"));
    }

    #[test]
    fn rejects_unterminated_block() {
        let bad = "-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n";
        assert!(split_combined_pem(bad).is_err());
    }

    /// BEGIN line missing its trailing `-----` should be rejected cleanly
    /// rather than interpreted as a multi-line label.
    #[test]
    fn rejects_malformed_begin_line() {
        let bad = "-----BEGIN GHOSTKEY_CERTIFICATE_V1\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----";
        assert!(split_combined_pem(bad).is_err());
    }

    /// Labels are uppercased before classification, so mixed-case labels
    /// still parse (PEM is conventionally uppercase but we're lenient).
    #[test]
    fn parses_mixed_case_labels() {
        let cert =
            "-----BEGIN Ghostkey_Certificate_V1-----\nAAAA\n-----END Ghostkey_Certificate_V1-----";
        let sk =
            "-----BEGIN Ed25519_Signing_Key_V1-----\nBBBB\n-----END Ed25519_Signing_Key_V1-----";
        let combined = format!("{cert}\n\n{sk}");
        assert!(split_combined_pem(&combined).is_ok());
    }

    /// SIGNING_KEY check runs before CERTIFICATE check, so a hypothetical
    /// label like `SIGNED_CERTIFICATE` would classify as CERTIFICATE (no
    /// `SIGNING_KEY` substring) rather than as signing key. Pin this.
    #[test]
    fn tie_breaks_signing_key_before_certificate() {
        // `SIGNING_KEY_CERTIFICATE` would be ambiguous; the more specific
        // `SIGNING_KEY` substring wins because it's checked first.
        let ambiguous = "-----BEGIN SIGNING_KEY_CERTIFICATE_V1-----\nAAAA\n-----END SIGNING_KEY_CERTIFICATE_V1-----";
        let real_cert =
            "-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nBBBB\n-----END GHOSTKEY_CERTIFICATE_V1-----";
        // `ambiguous` should be classified as SK, `real_cert` as cert.
        let combined = format!("{ambiguous}\n\n{real_cert}");
        let (c, s) = split_combined_pem(&combined).unwrap();
        assert_eq!(c, real_cert);
        assert_eq!(s, ambiguous);
    }

    #[test]
    fn rejects_blank_input() {
        // Blank input hits the "no certificate" arm (no BEGIN markers).
        // The UI layer short-circuits before calling this, but pin the
        // behaviour in case that changes.
        assert!(split_combined_pem("").is_err());
        assert!(split_combined_pem("   \n\n  \n").is_err());
    }
    fn backup(fp: &str, label: Option<&str>) -> ExportedGhostKey {
        ExportedGhostKey {
            fingerprint: fp.into(),
            certificate_pem: CERT.into(),
            signing_key_pem: SK.into(),
            label: label.map(Into::into),
            notary_info: "donation_amount:20".into(),
        }
    }

    /// The exact bytes Back up writes: one pretty-printed object. The PEM
    /// inside must come back with real newlines, not the `\n` escapes the
    /// old PEM-scan path handed the delegate (ghostkeys#71).
    #[test]
    fn imports_single_key_backup() {
        let json = serde_json::to_string_pretty(&backup("fp1", Some("Chat"))).unwrap();
        let items = parse_import_text(&json).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].certificate_pem, CERT);
        assert_eq!(items[0].signing_key_pem, SK);
        assert_eq!(items[0].label.as_deref(), Some("Chat"));
    }

    /// The exact bytes Export All writes: an array. Two identities used to
    /// be rejected as "extra PEM blocks".
    #[test]
    fn imports_export_all_backup() {
        let json =
            serde_json::to_string_pretty(&vec![backup("fp1", None), backup("fp2", Some(" "))])
                .unwrap();
        let items = parse_import_text(&json).unwrap();
        assert_eq!(items.len(), 2);
        assert!(items
            .iter()
            .all(|i| i.certificate_pem == CERT && i.signing_key_pem == SK));
        // A blank label is no label.
        assert!(items.iter().all(|i| i.label.is_none()));
    }

    /// A backup saved through a Windows editor: byte-order mark, CRLF,
    /// surrounding whitespace.
    #[test]
    fn imports_backup_with_bom_and_crlf() {
        let json = serde_json::to_string_pretty(&backup("fp1", None))
            .unwrap()
            .replace('\n', "\r\n");
        let items = parse_import_text(&format!("\u{feff}\r\n{json}\r\n")).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].signing_key_pem, SK);
    }

    #[test]
    fn rejects_empty_backup_array() {
        assert!(parse_import_text("[]")
            .unwrap_err()
            .contains("no identities"));
    }

    /// A truncated paste must say where it broke without echoing the key.
    #[test]
    fn truncated_backup_error_does_not_quote_the_key() {
        let json = serde_json::to_string_pretty(&backup("fp1", None)).unwrap();
        let cut = &json[..json.len() / 2];
        let err = parse_import_text(cut).unwrap_err();
        assert!(err.contains("line"));
        assert!(!err.contains("BBBB") && !err.contains("SIGNING_KEY"));
        // A wrong-typed field is the case where serde would quote the value.
        let wrong = json.replace("\"label\": null", "\"label\": 7").replacen(
            "\"fingerprint\": \"fp1\"",
            "\"fingerprint\": 7",
            1,
        );
        let err = parse_import_text(&wrong).unwrap_err();
        assert!(!err.contains("BBBB") && !err.contains("SIGNING_KEY"));
    }

    /// The freenet.org paste still goes through the PEM path.
    #[test]
    fn pem_paste_still_imports() {
        let items = parse_import_text(&format!("{CERT}\n\n{SK}")).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].label, None);
    }
}

fn reset_file_input(id: &str) {
    #[cfg(target_arch = "wasm32")]
    if let Some(input) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
    {
        let _ = js_sys::Reflect::set(&input, &"value".into(), &"".into());
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

/// The Import dialog. Adds what it imports to the vault itself, and closes
/// only when every identity landed, so a partial failure stays on screen.
#[component]
pub fn ImportDialog(on_close: EventHandler<()>) -> Element {
    let mut pasted = use_signal(String::new);
    // A picked file is parsed in place of the textarea and never copied into
    // it: a backup holds private keys, and the picker should not put them on
    // screen when nothing needs them to be.
    let mut picked = use_signal(|| None::<(String, String)>);
    let mut error_msg = use_signal(|| None::<String>);
    let mut importing = use_signal(|| false);

    let parsed = use_memo(move || {
        if let Some((_, text)) = picked.read().as_ref() {
            return Some(parse_import_text(text));
        }
        let text = pasted.read();
        if text.trim().is_empty() {
            None
        } else {
            Some(parse_import_text(&text))
        }
    });
    let ready = match &*parsed.read() {
        Some(Ok(items)) => Some(items.len()),
        _ => None,
    };
    let parse_err: Option<String> = match &*parsed.read() {
        Some(Err(e)) => Some(e.clone()),
        _ => None,
    };
    let picked_name = picked.read().as_ref().map(|(name, _)| name.clone());

    let show_parse_err = parse_err.is_some();
    // Closing mid-restore would cancel the identities not yet sent, so every
    // way out is shut until the delegate has answered for all of them.
    let close = use_callback(move |()| {
        if !*importing.peek() {
            on_close.call(());
        }
    });
    crate::components::modal_a11y::use_modal_focus_and_escape("import-dialog", close);

    rsx! {
        div {
            class: "overlay",
            onclick: move |_| close.call(()),

            div {
                id: "import-dialog",
                class: "dialog",
                role: "dialog",
                aria_modal: "true",
                aria_labelledby: "import-dialog-title",
                tabindex: "-1",
                onclick: move |e| e.stop_propagation(),

                div { class: "dialog-header",
                    h3 { id: "import-dialog-title", class: "dialog-title", "Import Identity" }
                    button {
                        r#type: "button",
                        class: "close-btn",
                        title: "Close import dialog",
                        aria_label: "Close import dialog",
                        onclick: move |_| close.call(()),
                        span { aria_hidden: "true", "\u{00d7}" }
                    }
                }

                div { class: "dialog-body",
                    div { class: "field",
                        label { class: "field-label", r#for: "import-file-input", "From a file" }
                        input {
                            id: "import-file-input",
                            class: "file-field",
                            r#type: "file",
                            accept: ".json,.pem,.txt,application/json,text/plain",
                            aria_describedby: "import-file-hint",
                            onchange: move |e: FormEvent| {
                                let Some(file) = e.files().into_iter().next() else {
                                    return;
                                };
                                error_msg.set(None);
                                if file.size() > MAX_IMPORT_FILE_BYTES {
                                    picked.set(None);
                                    error_msg.set(Some(format!("{} is too large to be a ghostkey backup.", file.name())));
                                    reset_file_input("import-file-input");
                                    return;
                                }
                                spawn(async move {
                                    match file.read_string().await {
                                        Ok(text) => picked.set(Some((file.name(), text))),
                                        Err(_) => {
                                            picked.set(None);
                                            error_msg.set(Some(format!("Could not read {}.", file.name())));
                                            reset_file_input("import-file-input");
                                        }
                                    }
                                });
                            },
                        }
                        span { id: "import-file-hint", class: "field-hint",
                            "A vault backup (ghostkey-....json or ghostkeys-backup-....json), or the .pem file from freenet.org."
                        }
                    }

                    if let Some(name) = picked_name {
                        div { class: "field picked-file",
                            span { "Using " code { class: "backup-filename", "{name}" } }
                            button {
                                r#type: "button",
                                class: "action-btn",
                                onclick: move |_| {
                                    picked.set(None);
                                    // Or picking the same file again fires no change.
                                    reset_file_input("import-file-input");
                                },
                                "Clear"
                            }
                        }
                    } else {
                        div { class: "field",
                            label { class: "field-label", r#for: "import-pem-input", "Or paste it" }
                            textarea {
                                id: "import-pem-input",
                                class: "pem-field",
                                placeholder: "Paste the Ghost Key text from freenet.org (both -----BEGIN ... blocks), or the backup text this vault gave you.",
                                rows: 10,
                                spellcheck: false,
                                autocomplete: "off",
                                aria_invalid: if show_parse_err { "true" } else { "false" },
                                aria_describedby: if show_parse_err { Some("import-pem-error") } else { None },
                                onmounted: move |e| {
                                    spawn(async move {
                                        let _ = e.set_focus(true).await;
                                    });
                                },
                                value: "{pasted}",
                                oninput: move |e| pasted.set(e.value()),
                            }
                        }
                    }

                    if let Some(err) = parse_err.as_ref() {
                        div { id: "import-pem-error", class: "error-banner", role: "alert", "{err}" }
                    }
                    if let Some(err) = error_msg.read().as_ref() {
                        div { class: "error-banner", role: "alert", "{err}" }
                    }
                }

                div { class: "dialog-footer",
                    button {
                        r#type: "button",
                        class: "action-btn",
                        disabled: *importing.read(),
                        onclick: move |_| close.call(()),
                        "Cancel"
                    }
                    button {
                        r#type: "button",
                        class: "btn-glow",
                        disabled: ready.is_none() || *importing.read(),
                        onclick: move |_| {
                            let Some(Ok(items)) = parsed.read().clone() else {
                                return;
                            };
                            importing.set(true);
                            error_msg.set(None);
                            spawn(async move {
                                let total = items.len();
                                let mut failures = Vec::new();
                                for (n, item) in items.into_iter().enumerate() {
                                    let name = item.label.clone().unwrap_or_else(|| format!("Identity {}", n + 1));
                                    match import_one(item).await {
                                        Ok(info) => super::ghostkey_list::restore_ghostkey(info),
                                        Err(e) if total == 1 => failures.push(e),
                                        Err(e) => failures.push(format!("{name}: {e}")),
                                    }
                                }
                                importing.set(false);
                                // A re-import is how a key that lost its
                                // signing half is repaired, and a new key can
                                // become the default, so recheck.
                                super::ghostkey_list::refresh_vault_facts();
                                let imported = total - failures.len();
                                if failures.is_empty() {
                                    toast::show(
                                        format!("Imported {}", identities(imported)),
                                        ToastKind::Success,
                                    );
                                    on_close.call(());
                                } else {
                                    // Stay open: closing would hide which
                                    // identities did not make it.
                                    error_msg.set(Some(format!(
                                        "Imported {} of {total}. {}",
                                        imported,
                                        failures.join(" ")
                                    )));
                                }
                            });
                        },
                        if *importing.read() {
                            "Importing..."
                        } else if let Some(n) = ready.filter(|n| *n > 1) {
                            "Import {n} identities"
                        } else {
                            "Import Identity"
                        }
                    }
                }
            }
        }
    }
}

/// Hand one identity to the delegate, then restore its label.
async fn import_one(item: ImportItem) -> Result<GhostKeyInfo, String> {
    let result = api::delegate::send_request(GhostkeyRequest::ImportGhostKey {
        certificate_pem: item.certificate_pem,
        signing_key_pem: item.signing_key_pem,
    })
    .await;
    match result {
        Ok(GhostkeyResponse::ImportResult {
            fingerprint,
            notary_info,
        }) => {
            let mut label = None;
            // A name the user has given since the backup was made wins.
            if let Some(l) = item.label {
                // Ask the delegate, not the page: the list may not have loaded,
                // and a name given since the backup must not be overwritten.
                // With no answer the name is left alone.
                if let Ok(GhostkeyResponse::GhostKeyList { keys }) =
                    api::delegate::send_request(GhostkeyRequest::ListGhostKeys).await
                {
                    let held = keys
                        .into_iter()
                        .find(|k| k.fingerprint == fingerprint)
                        .and_then(|k| k.label)
                        .filter(|held| !held.is_empty());
                    if held.is_some() {
                        label = held;
                    } else {
                        let set = api::delegate::send_request(GhostkeyRequest::SetLabel {
                            fingerprint: fingerprint.clone(),
                            label: l.clone(),
                        })
                        .await;
                        // Show the name only if the vault kept it.
                        if matches!(set, Ok(GhostkeyResponse::LabelSet { .. })) {
                            label = Some(l);
                        }
                    }
                }
            }
            Ok(GhostKeyInfo {
                fingerprint,
                label,
                notary_info,
                verifying_key_bytes: None,
                // Optimistic placeholder, corrected by the delegate on the
                // next list. False is the safe direction: over-warning costs
                // a nudge, under-warning the key.
                backed_up: false,
            })
        }
        Ok(GhostkeyResponse::Error { message }) => Err(message),
        Ok(GhostkeyResponse::PermissionDenied { .. })
        | Ok(GhostkeyResponse::AccessDenied { .. }) => Err("Import was not allowed.".into()),
        Ok(other) => Err(format!(
            "Unexpected response: {}",
            api::delegate::response_kind(&other)
        )),
        Err(e) => Err(e.to_string()),
    }
}
