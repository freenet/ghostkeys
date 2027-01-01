use std::collections::BTreeSet;

use dioxus::dioxus_core::spawn_forever;
use dioxus::prelude::*;
use ghostkey_common::{ExportedGhostKey, GhostKeyInfo, GhostkeyRequest, GhostkeyResponse};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

use super::ghostkey_import::ImportDialog;
use super::ghostkey_sign::SignDialog;
use super::toast::{self, ToastKind};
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
    merge_ghostkey(&mut GHOSTKEYS.write(), info);
}

/// An identity already listed keeps what it has.
fn merge_ghostkey(keys: &mut Vec<GhostKeyInfo>, info: GhostKeyInfo) {
    if !keys.iter().any(|k| k.fingerprint == info.fingerprint) {
        keys.push(info);
    }
}

/// List a restored identity. `info.label` is the name the delegate holds after
/// the restore, so it also replaces a blank one on a card already listed.
pub(crate) fn restore_ghostkey(info: GhostKeyInfo) {
    restore_into(&mut GHOSTKEYS.write(), info);
}

fn restore_into(keys: &mut Vec<GhostKeyInfo>, info: GhostKeyInfo) {
    match keys.iter_mut().find(|k| k.fingerprint == info.fingerprint) {
        Some(existing) => {
            if info.label.is_some() {
                existing.label = info.label;
            }
        }
        None => keys.push(info),
    }
}

/// The name the vault currently shows for this identity, if any.
fn current_label(fingerprint: &str) -> Option<String> {
    GHOSTKEYS
        .peek()
        .iter()
        .find(|k| k.fingerprint == fingerprint)
        .and_then(|k| k.label.clone())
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
    ". Unless it asked you where to save it, look in your Downloads folder or your browser's downloads list (Ctrl+J on Windows). Find the file, then confirm here. No file? Your browser may have blocked it without saying so: copy the backup text instead.";
const BACKUP_NOT_STARTED: &str =
    "Your browser could not be asked to save a file. Copy the backup text instead.";

/// Plain-text backup confirmation instructions built from the same constants as
/// `WhereIsTheFile` so screen-reader announcements never drift from visible copy.
fn backup_instruction_text(what: &str, filename: Option<&str>) -> String {
    let Some(filename) = filename else {
        return BACKUP_NOT_STARTED.to_string();
    };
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
/// Inside the gateway shell the download goes through the shell's download
/// proxy (freenet-core#4067), not an `<a download>` in this frame. Firefox,
/// LibreWolf and Safari check a download started in the app frame against
/// the SHELL's `frame-src 'self'`, which a `blob:` URL never matches, and
/// drop it without telling the page: the user sees nothing and no file
/// appears (ghostkeys#73, freenet-core#6629). The shell is a top-level page at
/// the node's real origin, so its download is not a frame load and goes
/// through. Outside a frame (`dx serve`, the browser suite) there is no shell,
/// and the anchor works.
#[cfg(target_arch = "wasm32")]
fn trigger_download(json: &str, filename: &str) -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    match shell_parent(&window) {
        Some((parent, origin)) => {
            let msg = js_sys::Object::new();
            let set = |k: &str, v: wasm_bindgen::JsValue| {
                let _ = js_sys::Reflect::set(&msg, &k.into(), &v);
            };
            set("__freenet_shell__", wasm_bindgen::JsValue::TRUE);
            set("type", "download".into());
            set("filename", filename.into());
            set("mimeType", "application/json".into());
            set("base64", base64_encode(json.as_bytes()).into());
            // The shell drops a second download within 2s of the last one,
            // silently, so a quick "Download again" would hand over nothing.
            // Hold it back until the shell will take it.
            let wait_ms =
                PROXY_GAP_MS - (js_sys::Date::now() - LAST_PROXY_DOWNLOAD.get()).min(PROXY_GAP_MS);
            LAST_PROXY_DOWNLOAD.set(js_sys::Date::now() + wait_ms.max(0.0));
            if wait_ms <= 0.0 {
                // Pinned to the node's origin, never "*": this message
                // carries a private key, and only the gateway's own shell
                // may receive it.
                return parent.post_message(&msg, &origin).is_ok();
            }
            wasm_bindgen_futures::spawn_local(async move {
                gloo_timers::future::sleep(std::time::Duration::from_millis(wait_ms as u64)).await;
                let _ = parent.post_message(&msg, &origin);
            });
            true
        }
        None => anchor_download(&window, json, filename),
    }
}

/// The shell's download proxy refuses a download within 2000 ms of the last;
/// a little margin for timer slop.
#[cfg(target_arch = "wasm32")]
const PROXY_GAP_MS: f64 = 2200.0;

#[cfg(target_arch = "wasm32")]
thread_local! {
    /// When the last proxied download was (or is scheduled to be) posted.
    static LAST_PROXY_DOWNLOAD: std::cell::Cell<f64> = const { std::cell::Cell::new(f64::MIN) };
}

/// The shell page this app is framed in, and its origin, or `None` when the
/// app is the top-level page.
///
/// The shell serves the app frame from its own origin (`frame-src 'self'`),
/// so the shell's origin is the origin of this document's URL -- even though
/// the sandbox makes this document's own `origin` "null".
#[cfg(target_arch = "wasm32")]
fn shell_parent(window: &web_sys::Window) -> Option<(web_sys::Window, String)> {
    let parent = window.parent().ok().flatten()?;
    if js_sys::Object::is(&parent, window) {
        return None;
    }
    let href = window.location().href().ok()?;
    let origin = web_sys::Url::new(&href).ok()?.origin();
    (origin.starts_with("http://") || origin.starts_with("https://")).then_some((parent, origin))
}

/// A plain `<a download>` click, for when there is no shell to ask.
///
/// The anchor is attached and the object URL revoked a minute later rather
/// than immediately: the two known ways this idiom has failed in older
/// engines, and keeping a few kilobytes alive for a minute costs nothing.
#[cfg(target_arch = "wasm32")]
fn anchor_download(window: &web_sys::Window, json: &str, filename: &str) -> bool {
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
    let Some(doc) = window.document() else {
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

/// Standard base64 with padding, which the shell's `atob` expects. Encoded
/// here rather than with `btoa`, which throws on any non-Latin-1 character
/// and so on a label with an accent or an emoji in it.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        out.push(CHARS[(n >> 18) as usize & 0x3f] as char);
        out.push(CHARS[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            CHARS[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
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
/// Only ever called from an explicit "I found the file" or "I saved it somewhere
/// safe" click, never from a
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

/// The user says they hold a copy of one identity's backup, whether as the
/// file or as its text. Records it, and only once the delegate has, drops the
/// pending backup (which holds the private key) and moves on.
fn confirm_card_backup(
    fingerprint: String,
    mut pending: Signal<Option<PendingBackup>>,
    mut announcement: Signal<Option<String>>,
) {
    spawn(async move {
        if mark_backed_up(vec![fingerprint.clone()]).await == 0 {
            toast::show(
                "Could not record the backup. The reminder stays; try again.".to_string(),
                ToastKind::Error,
            );
            return;
        }
        pending.set(None);
        announcement.set(Some(format!(
            "Backup confirmed for identity {fingerprint}."
        )));
        // Whichever backup control was used has just left the page.
        let used = [
            format!("card-confirm-btn-{fingerprint}"),
            format!("card-again-btn-{fingerprint}"),
            format!("card-manual-backup-{fingerprint}-saved"),
        ];
        focus_if_still_on_any_or_body(
            &used.each_ref().map(String::as_str),
            &format!("sign-btn-{fingerprint}"),
        );
    });
}

/// The same for the "Export All" bar.
fn confirm_export_all(fingerprints: Vec<String>) {
    resolve_export_all();
    focus_element_by_id("export-all-btn");
    // Not a component-scoped spawn: the control that was clicked has just been
    // removed from the page, and the writes must outlive it.
    dioxus::core::spawn_forever(async move {
        let confirmed = mark_backed_up(fingerprints).await;
        if confirmed > 0 {
            announce_vault_status(format!(
                "Backup confirmed for {}.",
                identities_phrase(confirmed)
            ));
        }
    });
}

/// Download a single identity. Does NOT record it as backed up.
///
/// `a.click()` returning tells us the browser accepted the download, not that
/// a file reached the disk -- a user with "ask where to save" enabled can
/// still cancel the dialog. Marking here would silence the reminder for a key
/// with no backup, which is the one failure that costs the key, so the marker
/// is set only when the user says the copy exists. `on_downloaded` fires when
/// the browser took the file, which is when it becomes reasonable to ask.
fn export_one(fingerprint: String, mut on_downloaded: Signal<Option<PendingBackup>>) {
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
                // Kept even when the browser took the file: it can still be dropped
                // silently (a gateway without the download proxy, ghostkeys#73), and the
                // copy-the-text fallback needs the same bytes.
                let filename = trigger_download(&json, &filename).then_some(filename);
                on_downloaded.set(Some(PendingBackup {
                    fingerprint,
                    filename,
                    json,
                }));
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
                // No success toast: the page only knows the browser was handed
                // the file, not that it reached the disk. The confirmation bar
                // says what happened and offers the text itself as a fallback,
                // which is the only way out when the browser blocked the
                // download without telling the page (ghostkeys#73).
                //
                // Replacing any earlier pending export is right: the bar now
                // names this file, and these are exactly the identities it
                // holds.
                let filename = trigger_download(&json, &filename).then_some(filename);
                *CONFIRM_EXPORT_ALL.write() = Some(PendingExportAll {
                    fingerprints: keys.into_iter().map(|k| k.fingerprint).collect(),
                    filename,
                    json,
                });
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
    /// The name the browser was asked to save it under. `None` if the browser
    /// could not even be asked.
    filename: Option<String>,
    /// The backup itself, for the copy-the-text fallback. Holds private keys:
    /// dropped as soon as the bar is resolved.
    json: String,
}

/// A single-identity backup awaiting the user's word. See `PendingExportAll`.
#[derive(Clone, PartialEq)]
struct PendingBackup {
    fingerprint: String,
    filename: Option<String>,
    json: String,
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

/// Ask the delegate again for what it works out from the whole set of
/// identities. Call after anything that adds, repairs or removes one.
pub fn refresh_vault_facts() {
    load_default_key();
    load_identity_presence();
}

/// Ask the delegate whether any stored identity has lost its signing key.
fn load_identity_presence() {
    // Not `spawn`: the Import dialog closes right after calling this.
    spawn_forever(async {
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
                // The removed identity may have been the default, or one the
                // "can no longer sign" warning was counting.
                refresh_vault_facts();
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

/// Ask the delegate which identity is the default. It picks one itself when
/// the user has not, so the answer changes as identities come and go.
fn load_default_key() {
    // Not `spawn`, for the same reason as `load_identity_presence`.
    spawn_forever(async {
        let result = crate::api::delegate::send_request(GhostkeyRequest::GetDefaultKey).await;
        if let Some(default) = reported_default(result) {
            *DEFAULT_KEY.write() = default;
        }
    });
}

/// The default the delegate reported, where `Some(None)` is "there is none".
/// `None` if it did not say, which is no reason to change what is shown.
fn reported_default(result: Result<GhostkeyResponse, DelegateCallError>) -> Option<Option<String>> {
    match result {
        Ok(GhostkeyResponse::DefaultKeyResult { fingerprint }) => Some(fingerprint),
        _ => None,
    }
}

/// How many times Set Default has been pressed, so that an overtaken press can
/// tell. See `set_default_identity`.
static SET_DEFAULT_PRESSES: GlobalSignal<u64> = GlobalSignal::new(|| 0);

/// Make an identity the default, showing it as such only once the delegate
/// says it is.
fn set_default_identity(fingerprint: String) {
    *SET_DEFAULT_PRESSES.write() += 1;
    let press = *SET_DEFAULT_PRESSES.peek();
    // Not `spawn`: a task cancelled with its card could not report a failure.
    spawn_forever(async move {
        let result = crate::api::delegate::send_request(GhostkeyRequest::SetDefaultKey {
            fingerprint: fingerprint.clone(),
        })
        .await;
        if let Some(message) = set_default_failure(&fingerprint, result) {
            toast::show(message, ToastKind::Error);
            return;
        }
        // The delegate stores the choice even for an identity that has lost its
        // signing key, but then goes on using another. Ask which it will use;
        // if it does not say, its confirmation stands.
        let result = crate::api::delegate::send_request(GhostkeyRequest::GetDefaultKey).await;
        let default = reported_default(result).unwrap_or_else(|| Some(fingerprint.clone()));
        let in_use = default.as_ref() == Some(&fingerprint);
        *DEFAULT_KEY.write() = default;
        if !in_use {
            // Unless a later press changed it again, which reports for itself.
            if *SET_DEFAULT_PRESSES.peek() == press {
                toast::show(
                    format!(
                        "{fingerprint} is not the default: the vault cannot use it, \
                         most likely because its private key is gone"
                    ),
                    ToastKind::Error,
                );
            }
            return;
        }
        announce_vault_status(format!("Identity {fingerprint} set as default."));
        focus_if_still_on_any_or_body(
            &[&format!("set-default-btn-{fingerprint}")],
            &format!("sign-btn-{fingerprint}"),
        );
    });
}

/// What to tell the user about the reply to Set Default, or `None` if the
/// delegate confirmed that it stored this identity as the default.
fn set_default_failure(
    fingerprint: &str,
    result: Result<GhostkeyResponse, DelegateCallError>,
) -> Option<String> {
    match result {
        // Replies are matched by arrival order, so check whose this is.
        Ok(GhostkeyResponse::DefaultKeySet { fingerprint: set }) if set == fingerprint => None,
        Ok(GhostkeyResponse::PermissionDenied { .. }) => Some(format!(
            "Could not make {fingerprint} the default: the vault is not allowed to sign with it"
        )),
        Ok(GhostkeyResponse::KeyNotFound { .. }) => Some(format!(
            "Could not make {fingerprint} the default: the vault no longer holds it"
        )),
        Ok(GhostkeyResponse::Error { message }) => Some(format!(
            "Could not make {fingerprint} the default: {message}"
        )),
        Ok(other) => Some(format!(
            "Could not make {fingerprint} the default: unexpected response {}",
            crate::api::delegate::response_kind(&other)
        )),
        // A timeout does not say whether the default changed.
        Err(e) => Some(format!(
            "Could not confirm {fingerprint} as the default: {e}. Reload to check."
        )),
    }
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
                pending.filename.as_deref(),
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

            crate::vault_move::MovedBanner {}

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
                    if pending.filename.is_some() {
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
                                move |_| confirm_export_all(fps.clone())
                            },
                            "I found the file"
                        }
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
                    // Keyed list of one: a different backup is a different control,
                    // so nothing revealed or "Copied" carries over to it.
                    for pending in std::iter::once(pending) {
                    ManualBackup {
                        key: "{text_key(&pending.json)}",
                        id: "export-all-manual-backup".to_string(),
                        label_suffix: " for all identities".to_string(),
                        json: pending.json.clone(),
                        on_saved: {
                            let fps = pending.fingerprints.clone();
                            move |_| confirm_export_all(fps.clone())
                        },
                    }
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
            crate::vault_move::OldAddressHint {}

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
///
/// Ends by pointing at the fallback. The browser can drop a download without
/// telling the page (a gateway without the download proxy, ghostkeys#73), so
/// "look harder" must never be the only advice.
#[component]
fn WhereIsTheFile(id: String, what: String, filename: Option<String>) -> Element {
    rsx! {
        span { id: "{id}", class: "backup-nag-text",
            if let Some(filename) = filename {
                "{BACKUP_INSTRUCTION_PREFIX}{what}{BACKUP_INSTRUCTION_MIDDLE}"
                code { class: "backup-filename", "{filename}" }
                "{BACKUP_INSTRUCTION_SUFFIX}"
            } else {
                "{BACKUP_NOT_STARTED}"
            }
        }
    }
}

/// Identifies a backup text without putting the text itself in a key.
fn text_key(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// The backup as text, for when no file arrived.
///
/// The text is the backup file's exact contents, so Import accepts it either
/// pasted or saved into a `.json` file (ghostkeys#71). It holds the private
/// key, so it stays hidden until the user has read what it is and asked for
/// it, and "Hide" puts it away again. `on_saved` is the user's word that they
/// kept a copy: apart from finding the file, the only thing that may set the
/// backed-up marker.
#[component]
fn ManualBackup(
    id: String,
    label_suffix: String,
    json: String,
    on_saved: EventHandler<()>,
) -> Element {
    let mut stage = use_signal(|| 0u8); // 0 closed, 1 warned, 2 revealed
    let mut copied = use_signal(|| None::<bool>);
    // Every step removes the control that was just used, so focus is handed to
    // the control that replaces it. Never on first render.
    let mut moved = use_signal(|| false);
    let focus_new = move |e: MountedEvent| {
        if *moved.peek() {
            spawn(async move {
                let _ = e.set_focus(true).await;
            });
        }
    };
    let mut go = move |next: u8| {
        moved.set(true);
        copied.set(None);
        stage.set(next);
    };
    let current = *stage.read();
    let text_id = format!("{id}-text");
    let warning_id = format!("{id}-warning");
    rsx! {
        div { class: "manual-backup",
            if current == 0 {
                button {
                    r#type: "button",
                    class: "action-btn",
                    aria_label: "Copy the backup text instead{label_suffix}",
                    onmounted: focus_new,
                    onclick: move |_| go(1),
                    "Copy the backup text instead"
                }
            } else {
                div { id: "{warning_id}", class: "backup-key-warning",
                    strong { "This text is your private key." }
                    " Anyone who sees it can use this identity, and it cannot be changed or revoked. Do not paste it into a chat, email or website. Save it in a password manager or a file you keep safe, named for example ghostkey-backup.json. To restore it, open Import and paste it or pick that file."
                }
                if current == 1 {
                    div { class: "manual-backup-actions",
                        button {
                            r#type: "button",
                            class: "action-btn action-backup",
                            aria_describedby: "{warning_id}",
                            onmounted: focus_new,
                            onclick: move |_| go(2),
                            "Show the backup text"
                        }
                        button {
                            r#type: "button",
                            class: "action-btn",
                            onclick: move |_| go(0),
                            "Cancel"
                        }
                    }
                } else {
                    textarea {
                        id: "{text_id}",
                        class: "pem-field backup-text",
                        aria_label: "Backup text{label_suffix}",
                        aria_describedby: "{warning_id}",
                        readonly: true,
                        rows: 8,
                        spellcheck: false,
                        autocomplete: "off",
                        onmounted: focus_new,
                        value: "{json}",
                    }
                    div { class: "manual-backup-actions",
                        button {
                            r#type: "button",
                            class: "action-btn",
                            onclick: {
                                let json = json.clone();
                                let text_id = text_id.clone();
                                move |_| {
                                    // The selection copy has to happen inside
                                    // the click itself, so it goes first.
                                    if copy_selection(&text_id) {
                                        copied.set(Some(true));
                                        return;
                                    }
                                    let json = json.clone();
                                    spawn(async move {
                                        copied.set(Some(copy_to_clipboard(&json).await));
                                    });
                                }
                            },
                            "Copy"
                        }
                        button {
                            id: "{id}-saved",
                            r#type: "button",
                            class: "action-btn action-backup",
                            onclick: move |_| on_saved.call(()),
                            "I saved it somewhere safe"
                        }
                        button {
                            r#type: "button",
                            class: "action-btn",
                            onclick: move |_| go(0),
                            "Hide"
                        }
                    }
                    span { class: "copy-status", role: "status",
                        match *copied.read() {
                            Some(true) => "Copied. Paste it somewhere safe now, then clear it from your clipboard by copying something else.",
                            Some(false) => "Your browser would not copy it. Select all the text in the box and copy it yourself.",
                            None => "",
                        }
                    }
                }
            }
        }
    }
}

/// Select the text box and copy the selection. The vault's frame is sandboxed
/// without clipboard permission, so `navigator.clipboard` is refused there
/// while this still works. Reached by reflection, like `copy_to_clipboard`.
#[cfg(target_arch = "wasm32")]
fn copy_selection(element_id: &str) -> bool {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return false;
    };
    let Some(el) = doc.get_element_by_id(element_id) else {
        return false;
    };
    let call = |target: &wasm_bindgen::JsValue, name: &str| {
        js_sys::Reflect::get(target, &name.into())
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
    };
    let Some(select) = call(&el, "select") else {
        return false;
    };
    if select.call0(&el).is_err() {
        return false;
    }
    call(&doc, "execCommand")
        .and_then(|exec| exec.call1(&doc, &"copy".into()).ok())
        .and_then(|ok| ok.as_bool())
        .unwrap_or(false)
}

#[cfg(not(target_arch = "wasm32"))]
fn copy_selection(_element_id: &str) -> bool {
    false
}

/// `navigator.clipboard.writeText`, reached by reflection so the UI needs no
/// extra `web-sys` features (the workspace manifest is a delegate-affecting
/// path). Resolves to whether the browser reports the text copied.
#[cfg(target_arch = "wasm32")]
async fn copy_to_clipboard(text: &str) -> bool {
    use wasm_bindgen::JsValue;
    let get = |obj: &JsValue, key: &str| js_sys::Reflect::get(obj, &JsValue::from_str(key)).ok();
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Some(clipboard) = get(&window, "navigator")
        .and_then(|n| get(&n, "clipboard"))
        .filter(|c| !c.is_undefined() && !c.is_null())
    else {
        return false;
    };
    let Some(write) =
        get(&clipboard, "writeText").and_then(|f| f.dyn_into::<js_sys::Function>().ok())
    else {
        return false;
    };
    let Ok(promise) = write.call1(&clipboard, &JsValue::from_str(text)) else {
        return false;
    };
    let Ok(promise) = promise.dyn_into::<js_sys::Promise>() else {
        return false;
    };
    wasm_bindgen_futures::JsFuture::from(promise).await.is_ok()
}

#[cfg(not(target_arch = "wasm32"))]
async fn copy_to_clipboard(_text: &str) -> bool {
    false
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
    // A name can arrive from outside (a restore), so the box follows the list.
    let listed_label = info.label.clone().unwrap_or_default();
    use_effect(use_reactive!(|listed_label| label_input.set(listed_label)));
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
    // Carries the file name the browser was asked to use, which the
    // confirmation shows, and the backup text for the fallback.
    let mut downloaded = use_signal(|| None::<PendingBackup>);
    // Confirmed elsewhere (Export All): drop this card's copy of the key.
    let backed_up = info.backed_up;
    use_effect(use_reactive!(|backed_up| {
        if backed_up && downloaded.peek().is_some() {
            downloaded.set(None);
        }
    }));
    let pending = downloaded
        .read()
        .as_ref()
        .filter(|p| p.fingerprint == info.fingerprint)
        .cloned();
    let card_live_text = if let Some(msg) = confirmed_announcement.read().as_ref() {
        msg.clone()
    } else if !info.backed_up {
        pending
            .as_ref()
            .map(|p| backup_instruction_text("this identity", p.filename.as_deref()))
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
                                if new_label == current_label(&fp).unwrap_or_default() {
                                    return;
                                }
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
                        if let Some(pending) = pending {
                            WhereIsTheFile {
                                id: format!("card-backup-instructions-{}", info.fingerprint),
                                what: "this identity".to_string(),
                                filename: pending.filename.clone(),
                            }
                            if pending.filename.is_some() {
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
                                        move |_| confirm_card_backup(fp.clone(), downloaded, confirmed_announcement)
                                    },
                                    "I found the file"
                                }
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
                            // Keyed list of one, as for Export All above.
                            for pending in std::iter::once(pending) {
                                ManualBackup {
                                    key: "{text_key(&pending.json)}",
                                    id: format!("card-manual-backup-{}", info.fingerprint),
                                    label_suffix: format!(" for identity {}", info.fingerprint),
                                    json: pending.json.clone(),
                                    on_saved: {
                                        let fp = fp_for_backup.clone();
                                        move |_| confirm_card_backup(fp.clone(), downloaded, confirmed_announcement)
                                    },
                                }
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
                                move |_| set_default_identity(fp.clone())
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
                            if crate::vault_move::at_new_address() {
                                "Delete this identity? A copy from before the vault moved can only be deleted at the vault's old address."
                            } else {
                                "Delete this identity?"
                            }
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
    #[test]
    fn restore_names_a_listed_identity_and_add_does_not() {
        let key = |label: Option<&str>| GhostKeyInfo {
            fingerprint: "fp1".into(),
            label: label.map(Into::into),
            notary_info: String::new(),
            verifying_key_bytes: None,
            backed_up: true,
        };
        let mut keys = vec![key(None)];
        merge_ghostkey(&mut keys, key(Some("Old")));
        assert_eq!(keys[0].label, None);
        restore_into(&mut keys, key(Some("Restored")));
        assert_eq!(keys[0].label.as_deref(), Some("Restored"));
        restore_into(&mut keys, key(None));
        assert_eq!(
            (keys.len(), keys[0].label.as_deref()),
            (1, Some("Restored"))
        );
    }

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

    /// The shell proxy decodes with `atob`, so this must be standard,
    /// padded base64 of the UTF-8 bytes -- including non-ASCII labels.
    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode("é🔑".as_bytes()), "w6nwn5SR");
    }

    #[test]
    fn identities_phrase_is_pluralised() {
        assert_eq!(identities_phrase(1), "1 identity");
        assert_eq!(identities_phrase(2), "2 identities");
        assert_eq!(identities_phrase(0), "0 identities");
    }

    #[test]
    fn backup_instruction_text_uses_shared_fragments() {
        let text = backup_instruction_text("this identity", Some("ghostkey-7bNq2Wft.json"));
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

    fn denied(fingerprint: &str) -> GhostkeyResponse {
        GhostkeyResponse::PermissionDenied {
            fingerprint: fingerprint.into(),
            requestor: SignatureRequestor::Delegate(freenet_stdlib::prelude::DelegateKey::new(
                [0u8; 32],
                freenet_stdlib::prelude::CodeHash::new([0u8; 32]),
            )),
        }
    }

    #[test]
    fn only_a_default_set_reply_naming_this_identity_makes_it_the_default() {
        let set = |fp: &str| {
            Ok(GhostkeyResponse::DefaultKeySet {
                fingerprint: fp.into(),
            })
        };
        assert_eq!(set_default_failure("abc", set("abc")), None);
        assert!(set_default_failure("abc", set("xyz")).is_some());
    }

    #[test]
    fn every_other_set_default_outcome_tells_the_user_why() {
        let why = |result| set_default_failure("abc", result).unwrap();
        assert!(why(Ok(denied("abc"))).contains("not allowed"));
        assert!(why(Ok(GhostkeyResponse::KeyNotFound {
            fingerprint: "abc".into(),
        }))
        .contains("no longer holds it"));
        assert!(why(Ok(GhostkeyResponse::Error {
            message: "disk full".into(),
        }))
        .contains("disk full"));
        assert!(why(Ok(deleted("abc"))).contains("unexpected response Deleted"));
        assert!(why(Err(DelegateCallError::TimedOut)).contains("Reload to check"));
    }

    #[test]
    fn the_default_is_cleared_when_there_is_none_and_kept_when_unknown() {
        let reported = |fingerprint: Option<&str>| {
            reported_default(Ok(GhostkeyResponse::DefaultKeyResult {
                fingerprint: fingerprint.map(Into::into),
            }))
        };
        assert_eq!(reported(Some("abc")), Some(Some("abc".into())));
        assert_eq!(reported(None), Some(None));
        assert_eq!(reported_default(Err(DelegateCallError::TimedOut)), None);
        assert_eq!(reported_default(Ok(deleted("abc"))), None);
    }

    #[test]
    fn every_other_outcome_tells_the_user_why() {
        let denied = removal_failure("abc", Ok(denied("abc")));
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
