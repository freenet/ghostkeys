use dioxus::prelude::*;

#[cfg(target_arch = "wasm32")]
thread_local! {
    static OPEN_MODALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_arch = "wasm32")]
fn set_app_shell_inert(inert: bool) {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("app-shell"))
    {
        if inert {
            let _ = el.set_attribute("inert", "");
        } else {
            let _ = el.remove_attribute("inert");
        }
    }
}

/// Traps Tab/Shift+Tab inside the modal identified by `dialog_id`, marks the
/// background `#app-shell` inert while open, closes the modal on window-level
/// Escape (even if focus moved to `document.body`, e.g. when a submit button
/// becomes disabled), and restores focus to the element that was active before
/// the dialog opened when the dialog unmounts.
pub fn use_modal_focus_and_escape(dialog_id: &'static str, on_close: EventHandler<()>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (dialog_id, on_close);
    }

    #[cfg(target_arch = "wasm32")]
    {
        use std::cell::RefCell;
        use std::rc::Rc;
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::JsCast;

        type KeydownClosure = Closure<dyn FnMut(web_sys::KeyboardEvent)>;
        type KeydownListenerSlot = Rc<RefCell<Option<KeydownClosure>>>;

        // Capture the triggering element before the dialog's `onmounted` moves focus,
        // and mark `#app-shell` inert immediately.
        let opener: Option<web_sys::HtmlElement> = use_hook(|| {
            let active = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.active_element())
                .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok());
            OPEN_MODALS.with(|count| {
                let next = count.get() + 1;
                count.set(next);
                if next == 1 {
                    set_app_shell_inert(true);
                }
            });
            active
        });

        let listener_slot: KeydownListenerSlot = use_hook(|| {
            let slot: KeydownListenerSlot = Rc::new(RefCell::new(None));
            let dialog_selector = format!(
                "#{dialog_id} button:not([disabled]), \
                 #{dialog_id} a[href], \
                 #{dialog_id} input:not([disabled]), \
                 #{dialog_id} textarea:not([disabled]), \
                 #{dialog_id} select:not([disabled]), \
                 #{dialog_id} [tabindex]:not([tabindex=\"-1\"])"
            );
            let closure = Closure::wrap(Box::new(move |ev: web_sys::KeyboardEvent| {
                if ev.is_composing() {
                    return;
                }
                let key = ev.key();
                if key == "Escape" {
                    ev.prevent_default();
                    on_close.call(());
                    return;
                }
                if key != "Tab" || ev.ctrl_key() || ev.alt_key() || ev.meta_key() {
                    return;
                }
                let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
                    return;
                };
                let Some(dialog) = doc.get_element_by_id(dialog_id) else {
                    return;
                };
                let Ok(nodes) = doc.query_selector_all(&dialog_selector) else {
                    return;
                };
                let mut focusables: Vec<web_sys::HtmlElement> = Vec::new();
                for i in 0..nodes.length() {
                    if let Some(node) = nodes.item(i) {
                        if let Ok(el) = node.dyn_into::<web_sys::HtmlElement>() {
                            if el.tab_index() >= 0
                                && !el.hidden()
                                && el.get_attribute("aria-hidden").as_deref() != Some("true")
                            {
                                focusables.push(el);
                            }
                        }
                    }
                }
                if focusables.is_empty() {
                    ev.prevent_default();
                    if let Ok(dlg) = dialog.dyn_into::<web_sys::HtmlElement>() {
                        let _ = dlg.focus();
                    }
                    return;
                }

                let active = doc.active_element();
                let active_in_dialog = active
                    .as_ref()
                    .is_some_and(|a| dialog.contains(Some(a.as_ref())));
                let first = &focusables[0];
                let last = &focusables[focusables.len() - 1];

                if !active_in_dialog {
                    ev.prevent_default();
                    let target = if ev.shift_key() { last } else { first };
                    let _ = target.focus();
                    return;
                }

                if let Some(active_el) = active {
                    let active_node: &web_sys::Node = active_el.as_ref();
                    if ev.shift_key() {
                        if active_node == first.as_ref() || active_node == dialog.as_ref() {
                            ev.prevent_default();
                            let _ = last.focus();
                        }
                    } else if active_node == last.as_ref() {
                        ev.prevent_default();
                        let _ = first.focus();
                    }
                }
            }) as Box<dyn FnMut(web_sys::KeyboardEvent)>);

            if let Some(win) = web_sys::window() {
                let _ = win
                    .add_event_listener_with_callback("keydown", closure.as_ref().unchecked_ref());
            }
            *slot.borrow_mut() = Some(closure);
            slot
        });

        use_drop(move || {
            if let Some(closure) = listener_slot.borrow_mut().take() {
                if let Some(win) = web_sys::window() {
                    let _ = win.remove_event_listener_with_callback(
                        "keydown",
                        closure.as_ref().unchecked_ref(),
                    );
                }
            }
            // Clear `inert` synchronously before restoring focus so the opener
            // inside `#app-shell` is focusable immediately even if Dioxus has
            // not patched the parent attribute yet.
            OPEN_MODALS.with(|count| {
                let next = count.get().saturating_sub(1);
                count.set(next);
                if next == 0 {
                    set_app_shell_inert(false);
                }
            });
            if let Some(el) = opener {
                if el.is_connected() {
                    let _ = el.focus();
                }
            }
        });
    }
}
