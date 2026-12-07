use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use dioxus::prelude::*;

pub(crate) const AUTO_DISMISS_MS: u32 = 5_000;
pub(crate) const AUTO_DISMISS_TICK_MS: u32 = 100;

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub message: String,
    pub kind: ToastKind,
    id: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ToastKind {
    Success,
    Error,
    Info,
}

/// Error notifications persist until the user explicitly dismisses them
/// (WCAG 2.2.1 Timing Adjustable) so screen-reader and keyboard users never
/// lose an error before finishing reading it.
pub(crate) fn should_auto_dismiss(kind: &ToastKind) -> bool {
    !matches!(kind, ToastKind::Error)
}

/// Advance the auto-dismiss timer by `step_ms` unless the user is hovering or
/// focusing the toast.
pub(crate) fn advance_auto_dismiss(elapsed_ms: u32, paused: bool, step_ms: u32) -> u32 {
    if paused {
        elapsed_ms
    } else {
        elapsed_ms.saturating_add(step_ms)
    }
}

static TOASTS: GlobalSignal<Vec<Toast>> = GlobalSignal::new(Vec::new);
static TOAST_COUNTER: GlobalSignal<u64> = GlobalSignal::new(|| 0);

// Keep pointer/focus pause flags outside the reactive `TOASTS` signal so
// hovering or focusing a toast never triggers unnecessary re-renders inside
// live regions.
thread_local! {
    static HOVERED_TOASTS: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
    static FOCUSED_TOASTS: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
}

fn is_toast_paused(id: u64) -> bool {
    HOVERED_TOASTS.with(|s| s.borrow().contains(&id))
        || FOCUSED_TOASTS.with(|s| s.borrow().contains(&id))
}

fn clear_toast_pause_state(id: u64) {
    HOVERED_TOASTS.with(|s| {
        s.borrow_mut().remove(&id);
    });
    FOCUSED_TOASTS.with(|s| {
        s.borrow_mut().remove(&id);
    });
}

fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

pub fn show(message: impl Into<String>, kind: ToastKind) {
    let id = {
        let mut c = TOAST_COUNTER.write();
        *c += 1;
        *c
    };
    TOASTS.write().push(Toast {
        message: message.into(),
        kind,
        id,
    });
}

fn set_toast_hovered(id: u64, hovered: bool) {
    HOVERED_TOASTS.with(|s| {
        let mut set = s.borrow_mut();
        if hovered {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    });
}

fn set_toast_focused(id: u64, focused: bool) {
    FOCUSED_TOASTS.with(|s| {
        let mut set = s.borrow_mut();
        if focused {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    });
}

#[component]
pub fn ToastContainer() -> Element {
    let mut timer_active = use_signal(|| false);

    // Run auto-dismiss timing inside the permanently mounted ToastContainer
    // scope so toasts triggered by closing dialogs (e.g. ImportDialog) are
    // never orphaned or cancelled on unmount, and avoid mutating TOASTS on
    // ticks when nothing expired.
    use_effect(move || {
        let needs_timer = TOASTS.read().iter().any(|t| should_auto_dismiss(&t.kind));
        if needs_timer && !*timer_active.peek() {
            timer_active.set(true);
            spawn(async move {
                let mut elapsed: HashMap<u64, u32> = HashMap::new();
                let mut last_ts = now_ms();
                loop {
                    gloo_timers::future::sleep(std::time::Duration::from_millis(
                        AUTO_DISMISS_TICK_MS as u64,
                    ))
                    .await;
                    let current_ts = now_ms();
                    let step_ms = if current_ts > last_ts {
                        ((current_ts - last_ts) as u32).clamp(1, 1_000)
                    } else {
                        AUTO_DISMISS_TICK_MS
                    };
                    last_ts = current_ts;

                    let snapshot: Vec<u64> = TOASTS
                        .peek()
                        .iter()
                        .filter(|t| should_auto_dismiss(&t.kind))
                        .map(|t| t.id)
                        .collect();
                    if snapshot.is_empty() {
                        timer_active.set(false);
                        break;
                    }
                    elapsed.retain(|id, _| snapshot.contains(id));
                    let mut expired: Vec<u64> = Vec::new();
                    for id in snapshot {
                        let paused = is_toast_paused(id);
                        let entry = elapsed.entry(id).or_insert(0);
                        *entry = advance_auto_dismiss(*entry, paused, step_ms);
                        if *entry >= AUTO_DISMISS_MS {
                            expired.push(id);
                        }
                    }
                    if !expired.is_empty() {
                        TOASTS.write().retain(|t| !expired.contains(&t.id));
                        for id in expired {
                            elapsed.remove(&id);
                            clear_toast_pause_state(id);
                        }
                    }
                }
            });
        }
    });

    let toasts = TOASTS.read();
    let polite_toasts: Vec<Toast> = toasts
        .iter()
        .filter(|t| t.kind != ToastKind::Error)
        .cloned()
        .collect();
    let error_toasts: Vec<Toast> = toasts
        .iter()
        .filter(|t| t.kind == ToastKind::Error)
        .cloned()
        .collect();

    // Keep separate polite and assertive sibling live regions permanently mounted
    // (never nested inside another aria-live ancestor) so screen readers announce
    // newly inserted toasts without duplicate or conflicting politeness signals.
    rsx! {
        div { class: "toast-container",
            div {
                class: "toast-region",
                role: "status",
                aria_live: "polite",
                aria_atomic: "false",
                for toast in polite_toasts {
                    ToastItem { key: "{toast.id}", toast }
                }
            }
            div {
                class: "toast-region",
                role: "alert",
                aria_live: "assertive",
                aria_atomic: "false",
                for toast in error_toasts {
                    ToastItem { key: "{toast.id}", toast }
                }
            }
        }
    }
}

/// When a user manually dismisses a focused toast, move focus synchronously
/// before removal to an adjacent toast close button or a predictable fallback
/// so keyboard focus never drops to `document.body`.
#[cfg(target_arch = "wasm32")]
fn restore_focus_on_toast_dismiss(dismissed_id: u64, remaining_ids: &[u64]) {
    use wasm_bindgen::JsCast;

    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    let close_id = format!("toast-close-{dismissed_id}");
    let focused_this_toast = doc
        .active_element()
        .is_some_and(|active| active.id() == close_id);
    if !focused_this_toast {
        return;
    }

    for next_id in remaining_ids {
        if let Some(el) = doc
            .get_element_by_id(&format!("toast-close-{next_id}"))
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = el.focus();
            return;
        }
    }

    // No remaining toasts: focus an open dialog's close button if one exists,
    // otherwise return focus to `#import-vault-btn`.
    if let Ok(Some(dlg_close)) = doc.query_selector(".dialog .close-btn") {
        if let Ok(el) = dlg_close.dyn_into::<web_sys::HtmlElement>() {
            let _ = el.focus();
            return;
        }
    }
    if let Some(el) = doc
        .get_element_by_id("import-vault-btn")
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn restore_focus_on_toast_dismiss(_dismissed_id: u64, _remaining_ids: &[u64]) {}

#[component]
fn ToastItem(toast: Toast) -> Element {
    let class = match toast.kind {
        ToastKind::Success => "toast toast-success",
        ToastKind::Error => "toast toast-error",
        ToastKind::Info => "toast toast-info",
    };
    let id = toast.id;

    rsx! {
        div {
            class: "{class}",
            onmouseenter: move |_| set_toast_hovered(id, true),
            onmouseleave: move |_| set_toast_hovered(id, false),
            onfocusin: move |_| set_toast_focused(id, true),
            onfocusout: move |_| set_toast_focused(id, false),
            span { "{toast.message}" }
            button {
                id: "toast-close-{id}",
                r#type: "button",
                class: "toast-close",
                title: "Dismiss notification",
                aria_label: "Dismiss notification",
                onclick: move |_| {
                    let remaining: Vec<u64> = TOASTS
                        .peek()
                        .iter()
                        .filter(|t| t.id != id)
                        .map(|t| t.id)
                        .collect();
                    restore_focus_on_toast_dismiss(id, &remaining);
                    clear_toast_pause_state(id);
                    TOASTS.write().retain(|t| t.id != id);
                },
                span { aria_hidden: "true", "\u{00d7}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_toasts_do_not_auto_dismiss() {
        assert!(!should_auto_dismiss(&ToastKind::Error));
        assert!(should_auto_dismiss(&ToastKind::Success));
        assert!(should_auto_dismiss(&ToastKind::Info));
    }

    #[test]
    fn auto_dismiss_pauses_while_hovered_or_focused() {
        let mut elapsed = 0;
        elapsed = advance_auto_dismiss(elapsed, false, AUTO_DISMISS_TICK_MS);
        assert_eq!(elapsed, AUTO_DISMISS_TICK_MS);
        elapsed = advance_auto_dismiss(elapsed, true, AUTO_DISMISS_TICK_MS);
        assert_eq!(elapsed, AUTO_DISMISS_TICK_MS);
        elapsed = advance_auto_dismiss(elapsed, false, AUTO_DISMISS_TICK_MS);
        assert_eq!(elapsed, AUTO_DISMISS_TICK_MS * 2);
    }

    #[test]
    fn pause_sets_isolate_ids_and_handle_overlapping_hover_and_focus() {
        let a = 101;
        let b = 102;
        clear_toast_pause_state(a);
        clear_toast_pause_state(b);
        assert!(!is_toast_paused(a));
        assert!(!is_toast_paused(b));

        set_toast_hovered(a, true);
        assert!(is_toast_paused(a));
        assert!(!is_toast_paused(b));

        set_toast_focused(a, true);
        set_toast_hovered(a, false);
        assert!(is_toast_paused(a));

        set_toast_focused(a, false);
        assert!(!is_toast_paused(a));

        set_toast_hovered(a, true);
        set_toast_focused(a, true);
        clear_toast_pause_state(a);
        assert!(!is_toast_paused(a));
    }
}
