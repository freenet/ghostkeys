//! The vault's move to a post-quantum address (`docs/vault-address-move.md`).
//!
//! Delegates from before the move know only the old address, so only a page
//! there can get keys out of them. That page therefore stays a working vault
//! after the move: it brings the keys into the current delegate, which shares
//! them with the new address, and then points there. The new address points back
//! for anyone whose keys have not come across.

use dioxus::prelude::*;

use crate::migration::{user_message, MigrationOutcome};

const OLD: &str = include_str!("../../published-contract/contract-id.txt");
const NEW: &str = include_str!("../../published-contract/contract-id-pq.txt");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Address {
    Old,
    New,
}

impl Address {
    fn of_path(path: &str) -> Option<Self> {
        // The gateway serves both `/v1/` and `/v2/`.
        let id = path.split_once("/contract/web/")?.1.split('/').next()?;
        [Self::Old, Self::New].into_iter().find(|a| a.id() == id)
    }

    fn id(self) -> &'static str {
        match self {
            Self::Old => OLD.trim(),
            Self::New => NEW.trim(),
        }
    }

    /// A link the gateway's shell follows from one contract to another.
    fn href(self) -> String {
        format!("/v1/contract/web/{}/", self.id())
    }
}

/// Where this page was loaded from. `None` off the two addresses, as on a
/// staging copy.
fn here() -> Option<Address> {
    #[cfg(target_arch = "wasm32")]
    return Address::of_path(&web_sys::window()?.location().pathname().ok()?);
    #[cfg(not(target_arch = "wasm32"))]
    None
}

pub(crate) fn at_new_address() -> bool {
    here() == Some(Address::New)
}

/// Whether this is the build that the old address keeps once the vault has
/// moved. Set only for that build: until then the new address is empty.
fn has_moved() -> bool {
    // So that the browser suite can show it.
    #[cfg(all(target_arch = "wasm32", feature = "example-data"))]
    if web_sys::window()
        .and_then(|w| w.location().hash().ok())
        .is_some_and(|hash| hash == "#moved")
    {
        return true;
    }
    option_env!("GHOSTKEYS_VAULT_MOVED").is_some()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Carry {
    Running,
    Done,
    Incomplete,
    /// A key that was just bought is still only in this page's address.
    NotImported,
}

static CARRY: GlobalSignal<Carry> = GlobalSignal::new(|| Carry::Running);

/// Record how the startup ended. `imported` is false if a key in the page's
/// address did not land. `listed` is whether the current delegate could be
/// listed before the sweep: without that, the sweep does not count the imports
/// that fail.
pub(crate) fn sweep_ended(imported: bool, listed: bool, outcome: Option<&MigrationOutcome>) {
    *CARRY.write() = carry(imported, listed, outcome);
}

/// Stricter than `user_message`, which keeps quiet about a delegate that did not
/// answer. That is no news on an ordinary visit, but here the user is about to
/// leave, and a node since 0.2.137 does answer for a delegate it does not have.
fn carry(imported: bool, listed: bool, outcome: Option<&MigrationOutcome>) -> Carry {
    match outcome {
        _ if !imported => Carry::NotImported,
        Some(o) if listed && o.undetermined == 0 && user_message(o).is_none() => Carry::Done,
        _ => Carry::Incomplete,
    }
}

/// At the old address, once the vault has moved: the way to the new one.
///
/// A link rather than a jump. The user may be in the middle of a backup, an
/// import or a removal, and this page is still the only one that can remove the
/// copies that older delegates hold.
#[component]
pub(crate) fn MovedBanner() -> Element {
    if here() != Some(Address::Old) || !has_moved() {
        return rsx! {};
    }
    let (text, link) = match *CARRY.read() {
        Carry::Running => (
            "The vault has a new address. Bringing your identities across first. \
             If your node asks whether to allow a copy, allow it.",
            None,
        ),
        Carry::Done => (
            "The vault has a new address, and your identities are ready there.",
            Some("Open the new address"),
        ),
        Carry::Incomplete => (
            "The vault has a new address, but some identities may not have come across. \
             Reload this page to try again, and allow the copy if your node asks.",
            Some("Open the new address anyway"),
        ),
        // No link: leaving would lose the key.
        Carry::NotImported => (
            "The vault has a new address, but your new identity is not saved yet. \
             Reload this page to try again. If that keeps failing, import it from \
             your backup before you leave.",
            None,
        ),
    };
    rsx! {
        div {
            id: "vault-moved",
            class: "return-banner",
            role: "status",
            span { class: "return-banner-text", "{text}" }
            if let Some(link) = link {
                a { class: "btn-glow return-link", href: Address::New.href(), "{link}" }
            }
        }
    }
}

/// At the new address: how to get at identities from before the move. Always
/// shown there, since the delegates that hold them will not say what they hold.
#[component]
pub(crate) fn OldAddressHint() -> Element {
    if !at_new_address() {
        return rsx! {};
    }
    rsx! {
        p { id: "old-address-hint", class: "empty-hint",
            "Missing an identity from before the vault moved? "
            a { class: "link-text", href: Address::Old.href(), "Open the vault's old address" }
            " once to bring it here."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_knows_which_address_it_is_at() {
        for address in [Address::Old, Address::New] {
            assert_eq!(Address::of_path(&address.href()), Some(address));
            let v2 = address.href().replace("/v1/", "/v2/");
            assert_eq!(Address::of_path(&v2), Some(address));
        }
        assert_ne!(Address::Old.href(), Address::New.href());
        for other in [
            "/",
            "/v1/contract/web/",
            "/v1/contract/web/5RSLEMcS3NFPLr9v78Cgo3K5i3tUgW7axuRxT6CV6PiY/",
        ] {
            assert_eq!(Address::of_path(other), None, "{other}");
        }
    }

    /// The old address must not say that the keys are across when one may not
    /// be: whoever believes it does not come back.
    #[test]
    fn only_a_clean_sweep_counts_as_carried() {
        let clean = MigrationOutcome {
            recovered: 2,
            not_registered: 9,
            ..MigrationOutcome::default()
        };
        assert_eq!(carry(true, true, Some(&clean)), Carry::Done);
        assert_eq!(carry(true, false, Some(&clean)), Carry::Incomplete);
        assert_eq!(carry(true, true, None), Carry::Incomplete);
        assert_eq!(carry(false, true, Some(&clean)), Carry::NotImported);
        assert_eq!(carry(false, false, None), Carry::NotImported);
        for bad in [
            MigrationOutcome {
                undetermined: 1,
                ..clean
            },
            MigrationOutcome {
                failed_imports: 1,
                ..clean
            },
            MigrationOutcome {
                answered_with_error: 1,
                ..clean
            },
            MigrationOutcome {
                present_but_silent: 1,
                ..clean
            },
            MigrationOutcome {
                present_but_unexportable: 1,
                ..clean
            },
        ] {
            assert_eq!(carry(true, true, Some(&bad)), Carry::Incomplete, "{bad:?}");
        }
    }
}
