use std::collections::HashMap;

use dioxus::prelude::*;

pub(crate) const AUTO_DISMISS_MS: u32 = 5_000;
pub(crate) const AUTO_DISMISS_TICK_MS: u32 = 100;

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub message: String,
    pub kind: ToastKind,
    id: u64,
    hovered: bool,
    focused: bool,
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
        hovered: false,
        focused: false,
    });
}

fn set_toast_hovered(id: u64, hovered: bool) {
    let mut toasts = TOASTS.write();
    if let Some(t) = toasts.iter_mut().find(|t| t.id == id) {
        t.hovered = hovered;
    }
}

fn set_toast_focused(id: u64, focused: bool) {
    let mut toasts = TOASTS.write();
    if let Some(t) = toasts.iter_mut().find(|t| t.id == id) {
        t.focused = focused;
    }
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
                loop {
                    gloo_timers::future::sleep(std::time::Duration::from_millis(
                        AUTO_DISMISS_TICK_MS as u64,
                    ))
                    .await;
                    let snapshot: Vec<(u64, bool)> = TOASTS
                        .peek()
                        .iter()
                        .filter(|t| should_auto_dismiss(&t.kind))
                        .map(|t| (t.id, t.hovered || t.focused))
                        .collect();
                    if snapshot.is_empty() {
                        timer_active.set(false);
                        break;
                    }
                    elapsed.retain(|id, _| snapshot.iter().any(|(sid, _)| sid == id));
                    let mut expired: Vec<u64> = Vec::new();
                    for (id, paused) in snapshot {
                        let entry = elapsed.entry(id).or_insert(0);
                        *entry = advance_auto_dismiss(*entry, paused, AUTO_DISMISS_TICK_MS);
                        if *entry >= AUTO_DISMISS_MS {
                            expired.push(id);
                        }
                    }
                    if !expired.is_empty() {
                        TOASTS.write().retain(|t| !expired.contains(&t.id));
                        for id in expired {
                            elapsed.remove(&id);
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
                r#type: "button",
                class: "toast-close",
                title: "Dismiss notification",
                aria_label: "Dismiss notification",
                onclick: move |_| TOASTS.write().retain(|t| t.id != id),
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
}
