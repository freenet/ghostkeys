use std::collections::BTreeSet;

use dioxus::dioxus_core::spawn_forever;
use dioxus::prelude::*;
use ghostkey_common::{ExportedGhostKey, GhostKeyInfo, GhostkeyRequest, GhostkeyResponse};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

use super::ghostkey_import::ImportDialog;
use super::ghostkey_sign::SignDialog;
use crate::api::delegate::DelegateCallError;

/// Where a user with no identities goes to get one.
///
/// The empty state used to render "freenet.org" as a `<span>` styled to look
/// like a link, so the one exit from an empty vault was not clickable. Links
/// straight to the donation form rather than the explainer: someone reading
/// this has already decided they want a ghostkey.
const PURCHASE_URL: &str = "https://freenet.org/ghostkey/create/";

pub static GHOSTKEYS: GlobalSignal<Vec<GhostKeyInfo>> = GlobalSignal::new(|| {
    #[cfg(feature = "example-data")]
    {
        vec![
            GhostKeyInfo {
                fingerprint: "3xKm9Rvp".into(),
                label: Some("Trading Identity".into()),
                notary_info: "donation_amount:100".into(),
                verifying_key_bytes: None,
                backed_up: true,
            },
            GhostKeyInfo {
                fingerprint: "7bNq2Wft".into(),
                label: Some("Chat Identity".into()),
                notary_info: "donation_amount:20".into(),
                verifying_key_bytes: None,
                backed_up: false,
            },
            GhostKeyInfo {
                fingerprint: "Hv5sRe8x".into(),
                label: None,
                notary_info: "donation_amount:5".into(),
                verifying_key_bytes: None,
                backed_up: false,
            },
        ]
    }
    #[cfg(not(feature = "example-data"))]
    {
        vec![]
    }
});

/// Add a ghostkey to the list, deduplicating by fingerprint.
pub fn add_ghostkey(info: GhostKeyInfo) {
    let mut keys = GHOSTKEYS.write();
    if !keys.iter().any(|k| k.fingerprint == info.fingerprint) {
        keys.push(info);
    }
}

/// File name of a single-identity backup.
///
/// Every download gets a fresh name. Browsers never overwrite: a second
/// `ghostkeys-backup.json` lands as `ghostkeys-backup (1).json`, so a
/// confirmation naming the bare file would send the user to the OLDER copy,
/// which may lack identities added since -- and confirming it would mark them
/// backed up (review of ghostkeys#70). A unique name means the file the
/// confirmation names is the file it is asking about.
fn single_backup_filename(fingerprint: &str, stamp: &str) -> String {
    format!("ghostkey-{fingerprint}-{stamp}.json")
}

/// File name of an "Export All" backup. See `single_backup_filename`.
fn all_backup_filename(stamp: &str) -> String {
    format!("ghostkeys-backup-{stamp}.json")
}

/// A stamp for the next backup file name: local time as `YYYY-MM-DD-HHMMSS`,
/// never repeated within a page session.
#[cfg(target_arch = "wasm32")]
fn backup_stamp() -> String {
    thread_local! {
        static LAST: std::cell::RefCell<(String, u32)> = const {
            std::cell::RefCell::new((String::new(), 0))
        };
    }
    let d = js_sys::Date::new_0();
    let now = format!(
        "{:04}-{:02}-{:02}-{:02}{:02}{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes(),
        d.get_seconds()
    );
    LAST.with(|last| next_stamp(&mut last.borrow_mut(), now))
}

/// Off wasm nothing is downloaded (see `trigger_download`), so the name is
/// never shown.
#[cfg(not(target_arch = "wasm32"))]
fn backup_stamp() -> String {
    String::new()
}

/// `now`, or `now-2`, `now-3`... if `now` was already handed out.
///
/// Seconds alone collide when two downloads land in the same second, and a
/// collision is exactly what makes the browser save "name (1).json" while the
/// confirmation names the older file.
fn next_stamp(last: &mut (String, u32), now: String) -> String {
    if last.0 == now {
        last.1 += 1;
        format!("{now}-{}", last.1)
    } else {
        *last = (now.clone(), 1);
        now
    }
}

/// "1 identity" / "3 identities".
fn identities_phrase(n: usize) -> String {
    if n == 1 {
        "1 identity".to_string()
    } else {
        format!("{n} identities")
    }
}

const BACKUP_INSTRUCTION_PREFIX: &str = "Your browser was asked to save ";
const BACKUP_INSTRUCTION_MIDDLE: &str = " as ";
const BACKUP_INSTRUCTION_SUFFIX: &str =
    ". Unless it asked you where to save it, look in your Downloads folder or your browser's downloads list (Ctrl+J on Windows). Find the file, then confirm here.";

/// Plain-text backup confirmation instructions built from the same constants as
/// `WhereIsTheFile` so screen-reader announcements never drift from visible copy.
fn backup_instruction_text(what: &str, filename: &str) -> String {
    format!(
        "{BACKUP_INSTRUCTION_PREFIX}{what}{BACKUP_INSTRUCTION_MIDDLE}{filename}{BACKUP_INSTRUCTION_SUFFIX}"
    )
}

#[cfg(target_arch = "wasm32")]
fn focus_element_by_id(id: &str) {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn focus_element_by_id(_id: &str) {}

/// Pure predicate for guarded async focus moves: move focus only if focus is
/// unset, on `document.body`, or still on one of `allowed_sources`.
fn should_move_focus(active_id: Option<&str>, is_body: bool, allowed_sources: &[&str]) -> bool {
    match active_id {
        None => true,
        Some(_) if is_body => true,
        Some(id) => allowed_sources.contains(&id),
    }
}

/// Focus `target_id` only if keyboard focus is currently on one of
/// `allowed_sources`, on `document.body`, or unset (so an async completion
/// never steals focus from a control the user navigated to in the meantime).
#[cfg(target_arch = "wasm32")]
fn focus_if_still_on_any_or_body(allowed_sources: &[&str], target_id: &str) {
    let should_move = web_sys::window()
        .and_then(|w| w.document())
        .is_some_and(|doc| match doc.active_element() {
            None => should_move_focus(None, false, allowed_sources),
            Some(active) => {
                let active_node: &web_sys::Node = active.as_ref();
                let is_body = doc.body().is_some_and(|b| {
                    <web_sys::HtmlElement as AsRef<web_sys::Node>>::as_ref(&b) == active_node
                });
                let id = active.id();
                should_move_focus(Some(id.as_str()), is_body, allowed_sources)
            }
        });
    if should_move {
        focus_element_by_id(target_id);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn focus_if_still_on_any_or_body(_allowed_sources: &[&str], _target_id: &str) {}

/// Hand `json` to the browser as a file download. Returns whether the
/// browser was handed a download -- NOT whether a file reached the disk, which
/// a page cannot observe (a "where to save" dialog can still be cancelled).
///
/// The return value matters: `export_all` used to claim success even when no
/// file was written, and the backup marker must never be set for a backup the
/// user does not have.
///
/// The anchor is attached to the document and the object URL is revoked a
/// minute later rather than immediately. Detached anchors and immediate revokes
/// both download correctly in current Chromium, Firefox and WebKit, including
/// inside the gateway's sandboxed iframe (checked 2026-12, ghostkeys#69), but
/// they are the two known ways this idiom has failed in older engines, and
/// keeping a few kilobytes alive for a minute costs nothing.
#[cfg(target_arch = "wasm32")]
fn trigger_download(json: &str, filename: &str) -> bool {
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type("application/json");
    let Ok(blob) = web_sys::Blob::new_with_str_sequence_and_options(
        &js_sys::Array::of1(&wasm_bindgen::JsValue::from_str(json)),
        &bag,
    ) else {
        return false;
    };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else {
        return false;
    };
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        let _ = web_sys::Url::revoke_object_url(&url);
        return false;
    };
    let Ok(a) = doc.create_element("a") else {
        let _ = web_sys::Url::revoke_object_url(&url);
        return false;
    };
    let _ = a.set_attribute("href", &url);
    let _ = a.set_attribute("download", filename);
    let _ = a.set_attribute("style", "display:none");
    let a: web_sys::HtmlElement = a.unchecked_into();
    let attached = doc.body().is_some_and(|b| b.append_child(&a).is_ok());
    a.click();
    if attached {
        a.remove();
    }
    wasm_bindgen_futures::spawn_local(async move {
        gloo_timers::future::sleep(std::time::Duration::from_secs(60)).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    true
}

/// Off wasm there is no browser to download into, so nothing is ever saved.
/// Saying so is what stops the caller marking keys as backed up.
#[cfg(not(target_arch = "wasm32"))]
fn trigger_download(_json: &str, _filename: &str) -> bool {
    false
}

/// Tell the delegate the user now holds a copy of these identities outside
/// the vault, clear their reminders locally, and return how many identities
/// the delegate confirmed.
///
/// Only ever called from an explicit "I found the file" click, never from a
/// download: the page cannot tell whether a file reached the disk, and a
/// marker set for a backup the user does not have would silence the one
/// warning standing between them and a lost key.
async fn mark_backed_up(fingerprints: Vec<String>) -> usize {
    let mut confirmed = 0usize;
    for fp in fingerprints {
        let marked = matches!(
            crate::api::delegate::send_request(GhostkeyRequest::MarkBackedUp {
                fingerprint: fp.clone(),
            })
            .await,
            Ok(GhostkeyResponse::BackedUpMarked { .. })
        );
        // Mirror into the local list only on confirmation, so a failed write
        // leaves the reminder showing rather than hiding it until reload.
        if marked {
            confirmed += 1;
            let mut keys = GHOSTKEYS.write();
            if let Some(k) = keys.iter_mut().find(|k| k.fingerprint == fp) {
                k.backed_up = true;
            }
        }
    }
    confirmed
}

/// Download a single identity. Does NOT record it as backed up.
///
/// `a.click()` returning tells us the browser accepted the download, not that
/// a file reached the disk -- a user with "ask where to save" enabled can
/// still cancel the dialog. Marking here would silence the reminder for a key
/// with no backup, which is the one failure that costs the key, so the marker
/// is set only when the user says the copy exists. `on_downloaded` fires when
/// the browser took the file, which is when it becomes reasonable to ask.
fn export_one(fingerprint: String, mut on_downloaded: Signal<Option<(String, String)>>) {
    spawn(async move {
        use super::toast::{self, ToastKind};

        let result = crate::api::delegate::send_request(GhostkeyRequest::ExportGhostKey {
            fingerprint: fingerprint.clone(),
        })
        .await;

        match result {
            Ok(GhostkeyResponse::ExportResult {
                fingerprint,
                certificate_pem,
                signing_key_pem,
                label,
            }) => {
                // `ExportResult` does not carry the notary info, but
                // `ExportAllGhostKeys` does. Fill it from the listed card so a
                // single-key backup file is byte-identical in shape to an
                // entry in a full one -- a backup format that varies by which
                // button produced it is a trap for whatever reads it later.
                let notary_info = GHOSTKEYS
                    .read()
                    .iter()
                    .find(|k| k.fingerprint == fingerprint)
                    .map(|k| k.notary_info.clone())
                    .unwrap_or_default();
                let exported = ExportedGhostKey {
                    fingerprint: fingerprint.clone(),
                    certificate_pem,
                    signing_key_pem,
                    label,
                    notary_info,
                };
                let json = serde_json::to_string_pretty(&exported).unwrap_or_default();
                let filename = single_backup_filename(&fingerprint, &backup_stamp());
                if trigger_download(&json, &filename) {
                    on_downloaded.set(Some((fingerprint, filename)));
                } else {
                    toast::show("Could not save the backup file", ToastKind::Error);
                }
            }
            // The user was asked to confirm and said no (or the dialog expired).
            // That is a decision, not a fault, so it must not read like one.
            Ok(GhostkeyResponse::PermissionDenied { .. })
            | Ok(GhostkeyResponse::AccessDenied { .. }) => {
                toast::show("Backup cancelled", ToastKind::Info);
            }
            Ok(GhostkeyResponse::Error { message }) => {
                toast::show(format!("Backup failed: {message}"), ToastKind::Error);
            }
            Err(e) => {
                toast::show(format!("Backup failed: {e}"), ToastKind::Error);
            }
            Ok(other) => {
                toast::show(
                    format!(
                        "Backup failed: unexpected response {}",
                        crate::api::delegate::response_kind(&other)
                    ),
                    ToastKind::Error,
                );
            }
        }
    });
}

/// Export every identity. `retry` is the confirmation bar's "Download again".
fn export_all(retry: bool) {
    // Bumped whenever the user resolves the bar. A "Download again" still
    // waiting on the delegate (its prompt can take a while) must not hand over
    // a file, or re-open the bar, for a backup the user has since confirmed or
    // dismissed. A fresh "Export All" click is always honoured.
    let generation = *EXPORT_ALL_RESOLVED.peek();
    spawn(async move {
        use super::toast::{self, ToastKind};

        let result = crate::api::delegate::send_request(GhostkeyRequest::ExportAllGhostKeys).await;

        match result {
            Ok(GhostkeyResponse::ExportAllResult { keys }) => {
                if keys.is_empty() {
                    toast::show("No ghostkeys to export", ToastKind::Info);
                    return;
                }
                let json = serde_json::to_string_pretty(&keys).unwrap_or_default();
                if retry && *EXPORT_ALL_RESOLVED.peek() != generation {
                    return;
                }
                let filename = all_backup_filename(&backup_stamp());
                if trigger_download(&json, &filename) {
                    // No success toast: the page only knows the browser was
                    // handed the file, not that it reached the disk. The
                    // confirmation bar says what happened and what to do.
                    //
                    // Replacing any earlier pending export is right: the bar
                    // now names this file, and these are exactly the
                    // identities it holds.
                    *CONFIRM_EXPORT_ALL.write() = Some(PendingExportAll {
                        fingerprints: keys.into_iter().map(|k| k.fingerprint).collect(),
                        filename,
                    });
                } else {
                    // Previously this reported success regardless, so a
                    // failed download looked like a completed backup.
                    toast::show("Could not save the backup file", ToastKind::Error);
                }
            }
            Ok(GhostkeyResponse::PermissionDenied { .. })
            | Ok(GhostkeyResponse::AccessDenied { .. }) => {
                toast::show("Export cancelled", ToastKind::Info);
            }
            Ok(GhostkeyResponse::Error { message }) => {
                toast::show(format!("Export failed: {message}"), ToastKind::Error);
            }
            Err(e) => {
                toast::show(format!("Export failed: {e}"), ToastKind::Error);
            }
            // Previously a silent `_ => {}`: a denial or an unexpected reply
            // left the user looking at a button that did nothing.
            Ok(other) => {
                toast::show(
                    format!(
                        "Export failed: unexpected response {}",
                        crate::api::delegate::response_kind(&other)
                    ),
                    ToastKind::Error,
                );
            }
        }
    });
}

/// A full export the browser was handed, awaiting the user's word that they
/// found the file. `Some(..)` renders the confirmation bar.
static CONFIRM_EXPORT_ALL: GlobalSignal<Option<PendingExportAll>> = GlobalSignal::new(|| None);

/// How many times the user has resolved the Export All bar (confirmed or
/// dismissed). See `export_all`.
static EXPORT_ALL_RESOLVED: GlobalSignal<u64> = GlobalSignal::new(|| 0);

/// Close the Export All bar on the user's say-so.
fn resolve_export_all() {
    *EXPORT_ALL_RESOLVED.write() += 1;
    *CONFIRM_EXPORT_ALL.write() = None;
}

#[derive(Clone, PartialEq)]
struct PendingExportAll {
    /// The identities in that file, and so the ones confirming marks.
    fingerprints: Vec<String>,
    /// The name the browser was asked to save it under.
    filename: String,
}

/// A validated contract instance id to offer the user a way back to, set once
/// a key imported from a purchase link has actually landed in the delegate.
static RETURN_TO: GlobalSignal<Option<ReturnTarget>> = GlobalSignal::new(|| {
    // Shown under `example-data` so `cargo make dev` and the browser suite
    // exercise it. Reaching this state for real needs a completed Stripe
    // purchase, which is not something a test can drive.
    #[cfg(feature = "example-data")]
    {
        Some(ReturnTarget {
            contract_id: "DLog47hEsrtuGT4N5XCeMBG45m4n1aWM89tBZXue2E1N".to_string(),
            path: Some("rooms/abc#/thread/12".to_string()),
        })
    }
    #[cfg(not(feature = "example-data"))]
    {
        None
    }
});

/// Where to send the user back to, once their key has landed.
#[derive(Clone, PartialEq)]
pub struct ReturnTarget {
    /// Validated contract instance id. The only thing that decides *which*
    /// app; the `/v1/contract/web/` prefix is synthesised, never supplied.
    contract_id: String,
    /// Validated relative suffix saying where inside that app. `None` is the
    /// app's root.
    path: Option<String>,
}

impl ReturnTarget {
    /// The href to render. Always relative and always under this contract:
    /// the prefix is built here, and `path` has already been refused if it
    /// could climb out of it.
    fn href(&self) -> String {
        match &self.path {
            Some(p) => format!("/v1/contract/web/{}/{p}", self.contract_id),
            None => format!("/v1/contract/web/{}/", self.contract_id),
        }
    }
}

/// Offer the user the trip back to wherever they were before they left to buy
/// a ghostkey. Both arguments must already be validated -- see `auto_import`.
pub fn offer_return_to(contract_id: String, path: Option<String>) {
    *RETURN_TO.write() = Some(ReturnTarget { contract_id, path });
}

static SHOW_IMPORT: GlobalSignal<bool> = GlobalSignal::new(|| false);
static SIGN_FINGERPRINT: GlobalSignal<Option<String>> = GlobalSignal::new(|| None);
static DEFAULT_KEY: GlobalSignal<Option<String>> = GlobalSignal::new(|| None);
static VAULT_ANNOUNCEMENT: GlobalSignal<(u64, String)> = GlobalSignal::new(|| (0, String::new()));

fn announce_vault_status(message: impl Into<String>) {
    let mut slot = VAULT_ANNOUNCEMENT.write();
    slot.0 += 1;
    slot.1 = message.into();
}

/// Modal dialogs rendered as siblings of `#app-shell` so marking `#app-shell`
/// `inert` while a dialog is open never disables the dialog itself.
#[component]
pub fn VaultDialogs() -> Element {
    let show_import = SHOW_IMPORT.read();
    let sign_fp = SIGN_FINGERPRINT.read();

    rsx! {
        if *show_import {
            ImportDialog {
                on_close: move || *SHOW_IMPORT.write() = false,
                on_import: move |info: GhostKeyInfo| {
                    add_ghostkey(info);
                    *SHOW_IMPORT.write() = false;
                },
            }
        }

        if let Some(fp) = sign_fp.as_ref() {
            SignDialog {
                fingerprint: fp.clone(),
                on_close: move || *SIGN_FINGERPRINT.write() = None,
            }
        }
    }
}

/// Identities whose certificate is present but whose signing key is gone.
///
/// `ListGhostKeys` never checks for the signing key, so these render as
/// perfectly healthy cards right up until the user tries to sign. Asking the
/// delegate directly is the only way the vault can tell.
static UNUSABLE_COUNT: GlobalSignal<usize> = GlobalSignal::new(|| 0);

/// Ask the delegate whether any stored identity has lost its signing key.
pub fn load_identity_presence() {
    spawn(async {
        if let Ok(GhostkeyResponse::IdentityPresence { unusable, .. }) =
            crate::api::delegate::send_request(GhostkeyRequest::HasIdentity).await
        {
            *UNUSABLE_COUNT.write() = unusable;
        }
    });
}

/// Identities whose removal has been sent to the delegate and not yet answered.
/// Global rather than card state: the task that clears it outlives the card.
static REMOVING: GlobalSignal<BTreeSet<String>> = GlobalSignal::new(BTreeSet::new);

/// Delete an identity, dropping its card only once the delegate says it has.
fn remove_identity(fingerprint: String) {
    REMOVING.write().insert(fingerprint.clone());
    // Not `spawn`: that ties the task to the card, and a task cancelled with
    // its card never sends anything (ghostkeys#72).
    spawn_forever(async move {
        // Older delegate versions first: until their copies are gone the
        // current one keeps its own, so a removal that is interrupted or fails
        // leaves the card in place to retry.
        let failure = if crate::migration::delete_older_copies(&fingerprint).await > 0 {
            Some(format!(
                "Could not remove {fingerprint}: a previous version of the vault may still hold a copy"
            ))
        } else {
            let result = crate::api::delegate::send_request(GhostkeyRequest::DeleteGhostKey {
                fingerprint: fingerprint.clone(),
            })
            .await;
            removal_failure(&fingerprint, result)
        };
        REMOVING.write().remove(&fingerprint);
        match failure {
            None => {
                let next_focus_id = focus_after_removing(&fingerprint);
                announce_vault_status(format!("Identity {fingerprint} removed."));
                GHOSTKEYS.write().retain(|k| k.fingerprint != fingerprint);
                focus_if_still_on_any_or_body(
                    &[&format!("removing-{fingerprint}")],
                    &next_focus_id,
                );
                // The removed identity may be one the "can no longer sign"
                // warning was counting.
                load_identity_presence();
            }
            Some(message) => {
                super::toast::show(message, super::toast::ToastKind::Error);
            }
        }
    });
}

/// Where keyboard focus goes once `fingerprint`'s card is gone: the next card,
/// else the previous one, else the Import button.
fn focus_after_removing(fingerprint: &str) -> String {
    let keys = GHOSTKEYS.peek();
    let neighbor = keys
        .iter()
        .position(|k| k.fingerprint == fingerprint)
        .and_then(|idx| {
            keys.get(idx + 1)
                .or_else(|| idx.checked_sub(1).and_then(|p| keys.get(p)))
        });
    match neighbor {
        Some(k) => format!("sign-btn-{}", k.fingerprint),
        None => "import-vault-btn".to_string(),
    }
}

/// What to tell the user about the reply to a delete, or `None` if the delegate
/// confirmed that this identity is gone.
fn removal_failure(
    fingerprint: &str,
    result: Result<GhostkeyResponse, DelegateCallError>,
) -> Option<String> {
    match result {
        // Replies are matched by arrival order, so check whose this is.
        Ok(GhostkeyResponse::Deleted {
            fingerprint: deleted,
        }) if deleted == fingerprint => None,
        Ok(GhostkeyResponse::PermissionDenied { .. }) => Some(format!(
            "Could not remove {fingerprint}: the vault is not allowed to delete it"
        )),
        Ok(GhostkeyResponse::Error { message }) => {
            Some(format!("Could not remove {fingerprint}: {message}"))
        }
        Ok(other) => Some(format!(
            "Could not remove {fingerprint}: unexpected response {}",
            crate::api::delegate::response_kind(&other)
        )),
        // A timeout does not say whether the delete happened.
        Err(e) => Some(format!(
            "Could not confirm removal of {fingerprint}: {e}. Reload to check."
        )),
    }
}

/// Load the default key from the delegate on startup.
pub fn load_default_key() {
    spawn(async {
        if let Ok(GhostkeyResponse::DefaultKeyResult {
            fingerprint: Some(fp),
        }) = crate::api::delegate::send_request(GhostkeyRequest::GetDefaultKey).await
        {
            *DEFAULT_KEY.write() = Some(fp);
        }
    });
}

#[component]
pub fn GhostKeyList() -> Element {
    let keys = GHOSTKEYS.read();
    let unusable = *UNUSABLE_COUNT.read();
    let confirm_all = CONFIRM_EXPORT_ALL.read();
    let return_to = RETURN_TO.read();
    let export_all_live_text = confirm_all
        .as_ref()
        .map(|pending| {
            backup_instruction_text(
                &identities_phrase(pending.fingerprints.len()),
                &pending.filename,
            )
        })
        .unwrap_or_default();
    let (vault_status_seq, vault_status_text) = VAULT_ANNOUNCEMENT.read().clone();

    rsx! {
        section { class: "vault-section",
            div { class: "section-header",
                div { class: "section-title-group",
                    h2 { class: "section-title", "Identities" }
                    span { class: "key-count", "{keys.len()}" }
                }
                div { class: "header-actions",
                    button {
                        id: "export-all-btn",
                        r#type: "button",
                        class: "action-btn",
                        onclick: move |_| export_all(false),
                        "Export All"
                    }
                    button {
                        id: "import-vault-btn",
                        r#type: "button",
                        class: "btn-glow",
                        onclick: move |_| *SHOW_IMPORT.write() = true,
                        span { class: "btn-icon", aria_hidden: "true", "+" }
                        span { "Import" }
                    }
                }
            }

            if let Some(target) = return_to.as_ref() {
                div {
                    class: "return-banner",
                    role: "region",
                    aria_label: "Return to calling application",
                    span { class: "return-banner-text",
                        "Your ghostkey is in the vault. Back to where you came from:"
                    }
                    a {
                        // Relative and same-origin. The gateway shell's
                        // navigation interceptor turns this into a
                        // cross-contract hop; it only accepts the
                        // /v1/contract/web/<key>/ shape, which is what the id
                        // was validated to produce.
                        class: "btn-glow return-link",
                        href: "{target.href()}",
                        // No app-supplied name is shown. The vault only knows
                        // the contract id, and rendering a name the link
                        // itself supplied would let any site label its button
                        // "Freenet Official".
                        "Return to {short_id(&target.contract_id)}"
                    }
                    button {
                        r#type: "button",
                        class: "action-btn",
                        onclick: move |_| {
                            *RETURN_TO.write() = None;
                            focus_element_by_id("export-all-btn");
                        },
                        "Stay here"
                    }
                }
            }

            if let Some(pending) = confirm_all.as_ref() {
                div {
                    class: "backup-nag",
                    role: "region",
                    aria_label: "Export all backup confirmation",
                    WhereIsTheFile {
                        id: "export-all-backup-instructions".to_string(),
                        what: identities_phrase(pending.fingerprints.len()),
                        filename: pending.filename.clone(),
                    }
                    button {
                        id: "export-all-confirm-btn",
                        r#type: "button",
                        class: "action-btn action-backup",
                        aria_describedby: "export-all-backup-instructions",
                        onmounted: move |_| {
                            focus_if_still_on_any_or_body(
                                &["export-all-btn"],
                                "export-all-confirm-btn",
                            );
                        },
                        onclick: {
                            let fps = pending.fingerprints.clone();
                            move |_| {
                                let fps = fps.clone();
                                resolve_export_all();
                                focus_element_by_id("export-all-btn");
                                spawn(async move {
                                    let confirmed = mark_backed_up(fps).await;
                                    if confirmed > 0 {
                                        announce_vault_status(format!(
                                            "Backup confirmed for {}.",
                                            identities_phrase(confirmed)
                                        ));
                                    }
                                });
                            }
                        },
                        "I found the file"
                    }
                    button {
                        r#type: "button",
                        class: "action-btn",
                        onclick: move |_| export_all(true),
                        "Download again"
                    }
                    button {
                        r#type: "button",
                        class: "action-btn",
                        onclick: move |_| {
                            resolve_export_all();
                            focus_element_by_id("export-all-btn");
                        },
                        "Dismiss"
                    }
                }
            }

            if unusable > 0 {
                div { class: "vault-warning", role: "alert",
                    strong {
                        if unusable == 1 {
                            "One identity can no longer sign."
                        } else {
                            "{unusable} identities can no longer sign."
                        }
                    }
                    if unusable == 1 {
                        " Its certificate is still here but the private key is gone, so it cannot be used or backed up. Re-import it from a backup to restore it."
                    } else {
                        " Their certificates are still here but the private keys are gone, so they cannot be used or backed up. Re-import them from a backup to restore them."
                    }
                }
            }

            if keys.is_empty() {
                div { class: "empty-vault",
                    div { class: "empty-icon", aria_hidden: "true" }
                    p { class: "empty-title", "No identities yet" }
                    p { class: "empty-hint",
                        "Ghostkeys are issued when you donate to Freenet. "
                        a {
                            class: "link-text",
                            href: PURCHASE_URL,
                            target: "_blank",
                            rel: "noopener noreferrer",
                            "Get one at freenet.org"
                            span { aria_hidden: "true", " \u{2197}" }
                            span { class: "sr-only", " (opens in a new tab)" }
                        }
                        ", then import it here."
                    }
                }
            } else {
                ul { class: "identity-stack", role: "list", aria_label: "Identities",
                    for (i, gk) in keys.iter().enumerate() {
                        GhostKeyCard { key: "{gk.fingerprint}", info: gk.clone(), index: i }
                    }
                }
            }

            div {
                class: "sr-only backup-live-region",
                role: "status",
                aria_live: "polite",
                aria_atomic: "true",
                "{export_all_live_text}"
            }
            div {
                class: "sr-only vault-status-live-region",
                role: "status",
                aria_live: "polite",
                aria_atomic: "true",
                if !vault_status_text.is_empty() {
                    span { key: "{vault_status_seq}", "{vault_status_text}" }
                }
            }
        }
    }
}

/// Shown once the browser has been handed a backup file, until the user says
/// they found it.
///
/// Names the file and says where browsers put it. The page cannot see whether
/// the file reached the disk, so this never says it did: a user told only
/// "Downloaded ... confirm you still have the file" could not find it and had
/// no name to search for (ghostkeys#69).
#[component]
fn WhereIsTheFile(id: String, what: String, filename: String) -> Element {
    rsx! {
        span { id: "{id}", class: "backup-nag-text",
            "{BACKUP_INSTRUCTION_PREFIX}{what}{BACKUP_INSTRUCTION_MIDDLE}"
            code { class: "backup-filename", "{filename}" }
            "{BACKUP_INSTRUCTION_SUFFIX}"
        }
    }
}

/// First 10 characters of a contract id, for a link label. Contract ids are
/// base58 and ~44 characters; the whole thing in a button is unreadable.
fn short_id(id: &str) -> String {
    let head: String = id.chars().take(10).collect();
    if id.chars().count() > 10 {
        format!("{head}\u{2026}")
    } else {
        head
    }
}

fn extract_json_field<'a>(info: &'a str, field: &str) -> Option<&'a str> {
    let key = format!("\"{}\":", field);
    let pos = info.find(&key)?;
    let after = &info[pos + key.len()..];
    let after = after.trim_start();
    if let Some(content) = after.strip_prefix('"') {
        // String value
        let end = content.find('"')?;
        Some(&content[..end])
    } else {
        // Numeric value
        let end = after.find(|c: char| !c.is_ascii_digit())?;
        Some(&after[..end])
    }
}

fn extract_amount(info: &str) -> Option<u32> {
    if info.starts_with('{') {
        extract_json_field(info, "amount").and_then(|s| s.parse().ok())
    } else {
        info.strip_prefix("donation_amount:")
            .and_then(|a| a.parse().ok())
    }
}

fn extract_date(info: &str) -> Option<String> {
    if info.starts_with('{') {
        extract_json_field(info, "delegate-key-created").and_then(|s| {
            let date_part = s.split(' ').next().unwrap_or(s);
            format_date(date_part)
        })
    } else {
        None
    }
}

/// Format "2024-08-13" as "13th August, 2024"
fn format_date(ymd: &str) -> Option<String> {
    let parts: Vec<&str> = ymd.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let year = parts[0];
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = parts[2].parse().ok()?;

    let month_name = match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => return None,
    };

    let suffix = match day {
        1 | 21 | 31 => "st",
        2 | 22 => "nd",
        3 | 23 => "rd",
        _ => "th",
    };

    Some(format!("{day}{suffix} {month_name}, {year}"))
}

fn parse_tier(info: &str) -> String {
    match extract_amount(info) {
        Some(amount) => format!("${amount}"),
        None => "donated".to_string(),
    }
}

fn tier_level(info: &str) -> &'static str {
    match extract_amount(info) {
        Some(100..) => "tier-high",
        Some(20..=99) => "tier-mid",
        Some(1..=19) => "tier-low",
        _ => "tier-unknown",
    }
}

#[component]
fn GhostKeyCard(info: GhostKeyInfo, index: usize) -> Element {
    let fp = info.fingerprint.clone();
    let fp_for_sign = info.fingerprint.clone();
    let fp_for_delete = info.fingerprint.clone();
    let fp_for_label = info.fingerprint.clone();
    let fp_for_default = info.fingerprint.clone();
    let fp_for_backup = info.fingerprint.clone();
    let tier_class = tier_level(&info.notary_info);
    let is_default = DEFAULT_KEY
        .read()
        .as_ref()
        .is_some_and(|dk| dk == &info.fingerprint);
    let delay = format!("{}ms", index * 80);
    let is_removing = REMOVING.read().contains(&info.fingerprint);
    let mut label_input = use_signal(|| info.label.clone().unwrap_or_default());
    let mut confirming_delete = use_signal(|| false);
    let mut restore_remove_focus = use_signal(|| false);
    let mut removal_attempted = use_signal(|| false);
    let remove_button_id = format!("remove-btn-{}", info.fingerprint);
    let remove_button_focus_id = remove_button_id.clone();
    let mut confirmed_announcement = use_signal(|| None::<String>);
    // Which fingerprint the browser has taken a backup file for.
    //
    // Holds the fingerprint rather than a bool because Dioxus reuses component
    // state across a re-render: deleting a card shifts the rest up, so a plain
    // flag could land on a card that was never downloaded and offer to mark it
    // backed up. Comparing against the card's own fingerprint makes that
    // impossible regardless of how the list moves.
    // Paired with the file name the browser was asked to use, which the
    // confirmation shows.
    let downloaded = use_signal(|| None::<(String, String)>);
    let downloaded_as = downloaded
        .read()
        .as_ref()
        .filter(|(fp, _)| *fp == info.fingerprint)
        .map(|(_, name)| name.clone());
    let card_live_text = if let Some(msg) = confirmed_announcement.read().as_ref() {
        msg.clone()
    } else if !info.backed_up {
        downloaded_as
            .as_deref()
            .map(|filename| backup_instruction_text("this identity", filename))
            .unwrap_or_default()
    } else {
        String::new()
    };

    rsx! {
        li {
            class: "identity-card {tier_class}",
            style: "animation-delay: {delay}",

            div { class: "card-glow", aria_hidden: "true" }

            article {
                class: "card-inner",
                aria_label: "Identity {info.fingerprint}",

                div { class: "card-top-row",
                    div { class: "fingerprint-group",
                        span { class: "fp-label", "ID" }
                        code { class: "fp-value", "{info.fingerprint}" }
                        if is_default {
                            span { class: "default-badge", "default" }
                        }
                    }
                    div { class: "card-meta",
                        if let Some(date) = extract_date(&info.notary_info) {
                            span { class: "meta-date", "tier est. {date}" }
                        }
                        div { class: "tier-pill",
                            "{parse_tier(&info.notary_info)}"
                        }
                    }
                }

                div { class: "card-identity",
                    input {
                        class: "label-input",
                        r#type: "text",
                        aria_label: "Identity name for {info.fingerprint}",
                        placeholder: "Name this identity...",
                        value: "{label_input}",
                        oninput: move |e| label_input.set(e.value()),
                        onkeydown: {
                            let fp = fp_for_label.clone();
                            move |e: KeyboardEvent| {
                                if e.key() == Key::Enter {
                                    e.prevent_default();
                                    // Blur the input to visually deselect
                                    #[cfg(target_arch = "wasm32")]
                                    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                                        if let Some(el) = doc.active_element() {
                                            let _ = el.dyn_into::<web_sys::HtmlElement>().map(|el| el.blur());
                                        }
                                    }
                                    let fp = fp.clone();
                                    let new_label = label_input.read().clone();
                                    spawn(async move {
                                        let _ = crate::api::delegate::send_request(
                                            GhostkeyRequest::SetLabel {
                                                fingerprint: fp.clone(),
                                                label: new_label.clone(),
                                            },
                                        ).await;
                                        let mut keys = GHOSTKEYS.write();
                                        if let Some(k) = keys.iter_mut().find(|k| k.fingerprint == fp) {
                                            k.label = if new_label.is_empty() { None } else { Some(new_label) };
                                        }
                                    });
                                }
                            }
                        },
                        onblur: {
                            let fp = fp.clone();
                            move |_| {
                                let fp = fp.clone();
                                let new_label = label_input.read().clone();
                                spawn(async move {
                                    let _ = crate::api::delegate::send_request(
                                        GhostkeyRequest::SetLabel {
                                            fingerprint: fp.clone(),
                                            label: new_label.clone(),
                                        },
                                    ).await;
                                    let mut keys = GHOSTKEYS.write();
                                    if let Some(k) = keys.iter_mut().find(|k| k.fingerprint == fp) {
                                        k.label = if new_label.is_empty() { None } else { Some(new_label) };
                                    }
                                });
                            }
                        },
                    }
                }

                if !info.backed_up {
                    div { class: "backup-nag",
                        if let Some(filename) = downloaded_as {
                            WhereIsTheFile {
                                id: format!("card-backup-instructions-{}", info.fingerprint),
                                what: "this identity".to_string(),
                                filename,
                            }
                            button {
                                id: "card-confirm-btn-{info.fingerprint}",
                                r#type: "button",
                                class: "action-btn action-backup",
                                aria_label: "I found the file for identity {info.fingerprint}",
                                aria_describedby: "card-backup-instructions-{info.fingerprint}",
                                onmounted: {
                                    let fp = info.fingerprint.clone();
                                    move |_| {
                                        let src = format!("card-backup-btn-{fp}");
                                        let dst = format!("card-confirm-btn-{fp}");
                                        focus_if_still_on_any_or_body(&[src.as_str()], &dst);
                                    }
                                },
                                onclick: {
                                    let fp = fp_for_backup.clone();
                                    move |_| {
                                        let fp = fp.clone();
                                        spawn(async move {
                                            let confirmed = mark_backed_up(vec![fp.clone()]).await;
                                            if confirmed > 0 {
                                                confirmed_announcement.set(Some(format!(
                                                    "Backup confirmed for identity {fp}."
                                                )));
                                                let confirm_id = format!("card-confirm-btn-{fp}");
                                                let again_id = format!("card-again-btn-{fp}");
                                                focus_if_still_on_any_or_body(
                                                    &[confirm_id.as_str(), again_id.as_str()],
                                                    &format!("sign-btn-{fp}"),
                                                );
                                            }
                                        });
                                    }
                                },
                                "I found the file"
                            }
                            button {
                                id: "card-again-btn-{info.fingerprint}",
                                r#type: "button",
                                class: "action-btn",
                                aria_label: "Download again for identity {info.fingerprint}",
                                onclick: {
                                    let fp = fp_for_backup.clone();
                                    move |_| {
                                        confirmed_announcement.set(None);
                                        export_one(fp.clone(), downloaded);
                                    }
                                },
                                "Download again"
                            }
                        } else {
                            span { class: "backup-nag-text",
                                "Only this vault holds this key. Save a copy so a lost node does not lose the identity."
                            }
                            button {
                                id: "card-backup-btn-{info.fingerprint}",
                                r#type: "button",
                                class: "action-btn action-backup",
                                aria_label: "Back up identity {info.fingerprint}",
                                onclick: {
                                    let fp = fp_for_backup.clone();
                                    move |_| {
                                        confirmed_announcement.set(None);
                                        export_one(fp.clone(), downloaded);
                                    }
                                },
                                "Back up"
                            }
                        }
                    }
                }

                div { class: "card-actions-row",
                    button {
                        id: "sign-btn-{info.fingerprint}",
                        r#type: "button",
                        class: "action-btn action-sign",
                        aria_label: "Sign with identity {info.fingerprint}",
                        onclick: move |_| *SIGN_FINGERPRINT.write() = Some(fp_for_sign.clone()),
                        "Sign"
                    }
                    if !is_default {
                        button {
                            id: "set-default-btn-{info.fingerprint}",
                            r#type: "button",
                            class: "action-btn",
                            aria_label: "Set Default for identity {info.fingerprint}",
                            onclick: {
                                let fp = fp_for_default.clone();
                                move |_| {
                                    let fp = fp.clone();
                                    spawn(async move {
                                        let _ = crate::api::delegate::send_request(
                                            GhostkeyRequest::SetDefaultKey { fingerprint: fp.clone() },
                                        ).await;
                                        *DEFAULT_KEY.write() = Some(fp.clone());
                                        announce_vault_status(format!(
                                            "Identity {fp} set as default."
                                        ));
                                        focus_if_still_on_any_or_body(
                                            &[&format!("set-default-btn-{fp}")],
                                            &format!("sign-btn-{fp}"),
                                        );
                                    });
                                }
                            },
                            "Set Default"
                        }
                    }
                    if is_removing {
                        span {
                            id: "removing-{info.fingerprint}",
                            class: "confirm-prompt",
                            // Holds keyboard focus while the Yes button is gone.
                            tabindex: "-1",
                            onmounted: move |e| {
                                spawn(async move {
                                    let _ = e.set_focus(true).await;
                                });
                            },
                            "Removing\u{2026}"
                        }
                    } else if *confirming_delete.read() {
                        span {
                            id: "delete-confirm-prompt-{info.fingerprint}",
                            class: "confirm-prompt",
                            role: "alert",
                            "Delete this identity?"
                        }
                        button {
                            r#type: "button",
                            class: "action-btn action-confirm-yes",
                            aria_label: "Yes, delete identity {info.fingerprint}",
                            aria_describedby: "delete-confirm-prompt-{info.fingerprint}",
                            onkeydown: move |e: KeyboardEvent| {
                                if e.key() == Key::Escape {
                                    e.prevent_default();
                                    restore_remove_focus.set(true);
                                    confirming_delete.set(false);
                                }
                            },
                            onclick: move |_| {
                                restore_remove_focus.set(true);
                                removal_attempted.set(true);
                                confirming_delete.set(false);
                                remove_identity(fp_for_delete.clone());
                            },
                            "Yes"
                        }
                        button {
                            r#type: "button",
                            class: "action-btn",
                            aria_label: "No, keep identity {info.fingerprint}",
                            aria_describedby: "delete-confirm-prompt-{info.fingerprint}",
                            onmounted: move |e| {
                                spawn(async move {
                                    let _ = e.set_focus(true).await;
                                });
                            },
                            onkeydown: move |e: KeyboardEvent| {
                                if e.key() == Key::Escape {
                                    e.prevent_default();
                                    restore_remove_focus.set(true);
                                    confirming_delete.set(false);
                                }
                            },
                            onclick: move |_| {
                                restore_remove_focus.set(true);
                                confirming_delete.set(false);
                            },
                            "No"
                        }
                    } else {
                        button {
                            r#type: "button",
                            class: "action-btn action-delete",
                            id: "{remove_button_id}",
                            aria_label: "Remove identity {info.fingerprint}",
                            onmounted: move |e| {
                                if *restore_remove_focus.peek() {
                                    restore_remove_focus.set(false);
                                    // Back from a failed removal the user may
                                    // be elsewhere by now; leave them there.
                                    if *removal_attempted.peek() {
                                        focus_if_still_on_any_or_body(&[], &remove_button_focus_id);
                                    } else {
                                        spawn(async move {
                                            let _ = e.set_focus(true).await;
                                        });
                                    }
                                }
                            },
                            onclick: move |_| confirming_delete.set(true),
                            "Remove"
                        }
                    }
                }

                div {
                    class: "sr-only card-backup-live-region",
                    role: "status",
                    aria_live: "polite",
                    aria_atomic: "true",
                    "{card_live_text}"
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each download is named by time so a repeat never collides with an
    /// older file (browsers would save it as "name (1).json" and the
    /// confirmation would point at the older copy). The browser suite checks
    /// that the name shown is the name downloaded.
    #[test]
    fn backup_filenames() {
        assert_eq!(
            single_backup_filename("7bNq2Wft", "2026-12-04-235912"),
            "ghostkey-7bNq2Wft-2026-12-04-235912.json"
        );
        assert_eq!(
            all_backup_filename("2026-12-04-235912"),
            "ghostkeys-backup-2026-12-04-235912.json"
        );
    }

    #[test]
    fn stamps_never_repeat() {
        let mut last = (String::new(), 0);
        let t = "2026-12-04-235912".to_string();
        assert_eq!(next_stamp(&mut last, t.clone()), t);
        assert_eq!(next_stamp(&mut last, t.clone()), format!("{t}-2"));
        assert_eq!(next_stamp(&mut last, t.clone()), format!("{t}-3"));
        let u = "2026-12-04-235913".to_string();
        assert_eq!(next_stamp(&mut last, u.clone()), u);
        assert_eq!(next_stamp(&mut last, u.clone()), format!("{u}-2"));
    }

    #[test]
    fn identities_phrase_is_pluralised() {
        assert_eq!(identities_phrase(1), "1 identity");
        assert_eq!(identities_phrase(2), "2 identities");
        assert_eq!(identities_phrase(0), "0 identities");
    }

    #[test]
    fn backup_instruction_text_uses_shared_fragments() {
        let text = backup_instruction_text("this identity", "ghostkey-7bNq2Wft.json");
        assert!(text.starts_with(BACKUP_INSTRUCTION_PREFIX));
        assert!(text.contains("this identity as ghostkey-7bNq2Wft.json"));
        assert!(text.ends_with(BACKUP_INSTRUCTION_SUFFIX));
    }

    #[test]
    fn focus_guard_only_moves_from_allowed_source_or_body() {
        assert!(should_move_focus(None, false, &["card-confirm-btn-a"]));
        assert!(should_move_focus(Some(""), true, &["card-confirm-btn-a"]));
        assert!(should_move_focus(
            Some("card-confirm-btn-a"),
            false,
            &["card-confirm-btn-a", "card-again-btn-a"]
        ));
        assert!(should_move_focus(
            Some("card-again-btn-a"),
            false,
            &["card-confirm-btn-a", "card-again-btn-a"]
        ));
        assert!(!should_move_focus(
            Some("other-card-input"),
            false,
            &["card-confirm-btn-a", "card-again-btn-a"]
        ));
    }

    use ghostkey_common::SignatureRequestor;

    fn deleted(fingerprint: &str) -> GhostkeyResponse {
        GhostkeyResponse::Deleted {
            fingerprint: fingerprint.into(),
        }
    }

    #[test]
    fn only_a_deleted_reply_naming_this_identity_removes_it() {
        assert_eq!(removal_failure("abc", Ok(deleted("abc"))), None);
        assert!(removal_failure("abc", Ok(deleted("xyz"))).is_some());
    }

    #[test]
    fn every_other_outcome_tells_the_user_why() {
        let requestor = SignatureRequestor::Delegate(freenet_stdlib::prelude::DelegateKey::new(
            [0u8; 32],
            freenet_stdlib::prelude::CodeHash::new([0u8; 32]),
        ));
        let denied = removal_failure(
            "abc",
            Ok(GhostkeyResponse::PermissionDenied {
                fingerprint: "abc".into(),
                requestor,
            }),
        );
        assert!(denied.unwrap().contains("not allowed"));

        let error = removal_failure(
            "abc",
            Ok(GhostkeyResponse::Error {
                message: "disk full".into(),
            }),
        );
        assert!(error.unwrap().contains("disk full"));

        let timed_out = removal_failure("abc", Err(DelegateCallError::TimedOut));
        assert!(timed_out.unwrap().contains("Reload to check"));
    }
}
