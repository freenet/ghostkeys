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

    // Keep the live-region container mounted even when empty so assistive
    // technology observes newly inserted toasts reliably.
    rsx! {
        div {
            class: "toast-container",
            aria_live: "polite",
            aria_atomic: "false",
            for toast in toasts.iter() {
                ToastItem { key: "{toast.id}", toast: toast.clone() }
            }
        }
    }
}

#[component]
fn ToastItem(toast: Toast) -> Element {
    let (class, role) = match toast.kind {
        ToastKind::Success => ("toast toast-success", "status"),
        ToastKind::Error => ("toast toast-error", "alert"),
        ToastKind::Info => ("toast toast-info", "status"),
    };
    let id = toast.id;

    rsx! {
        div {
            class: "{class}",
            role: "{role}",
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
