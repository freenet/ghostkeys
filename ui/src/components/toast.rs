use dioxus::prelude::*;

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
    });

    // Auto-dismiss after 5 seconds
    spawn(async move {
        gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        TOASTS.write().retain(|t| t.id != id);
    });
}

#[component]
pub fn ToastContainer() -> Element {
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
