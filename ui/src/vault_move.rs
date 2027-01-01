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
        let id = path.strip_prefix("/v1/contract/web/")?.split('/').next()?;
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
}

static CARRY: GlobalSignal<Carry> = GlobalSignal::new(|| Carry::Running);

/// Record how the recovery sweep ended. `listed` is whether the current
/// delegate could be listed before it: without that, the sweep does not count
/// the imports that fail.
pub(crate) fn sweep_ended(listed: bool, outcome: Option<&MigrationOutcome>) {
    *CARRY.write() = carry(listed, outcome);
}

fn carry(listed: bool, outcome: Option<&MigrationOutcome>) -> Carry {
    match outcome {
        Some(outcome) if listed && user_message(outcome).is_none() => Carry::Done,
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
            undetermined: 9,
            ..MigrationOutcome::default()
        };
        assert_eq!(carry(true, Some(&clean)), Carry::Done);
        assert_eq!(carry(false, Some(&clean)), Carry::Incomplete);
        assert_eq!(carry(true, None), Carry::Incomplete);
        for bad in [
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
            assert_eq!(carry(true, Some(&bad)), Carry::Incomplete, "{bad:?}");
        }
    }
}
