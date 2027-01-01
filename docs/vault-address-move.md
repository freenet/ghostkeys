# Moving the vault to its post-quantum address

The vault's address is made from one Ed25519 key, which a quantum computer could forge one day.
It moves once, to an address made from a set of keys that includes post-quantum ones (freenet/freenet-core#6568).

| | Address | Key file in `~/.config/ghostkeys/` |
|---|---|---|
| Old | `published-contract/contract-id.txt` | `web-container-keys.toml` |
| New | `published-contract/contract-id-pq.txt` | `web-container-keys-pq.toml` (holds the old key too) |

Nothing is published at the new address yet.

## Why it needs care

A delegate knows an app by its address, so to the delegate a vault at a new address is a stranger.
It would see no keys and could not get any.
The delegate therefore gives the new address whatever rights it gives the old one on a key, in the same write.
The new address gives the old one nothing, and no other app gains anything.

Delegates from before this change cannot learn the new address.
Only a page at the old address can get keys out of them, so that page has to stay a working vault.

## Steps

Each publish needs Ian's approval.

1. **Check the new address.**
   Part of it is the hash of the shared web container, which was not in a freenet release when the address was made.
   With `fdev` from the first release that has `fdev website address`, this must print nothing:

   ```bash
   diff <(fdev website address --key ~/.config/ghostkeys/web-container-keys-pq.toml) published-contract/contract-id-pq.txt
   ```

   If it differs, put the address it prints in `contract-id-pq.txt`.
   That re-keys the delegate, so do it before step 2.
2. **Publish this release at the old address:** `cargo make publish-ghostkeys`, then the pointer record.
   Whoever opens the vault from now on has their keys shared with the new address.
3. **Publish the same delegate at the new address:** `cargo make publish-ghostkeys-pq`.
   Run it from an up-to-date `main`: step 2 added the delegate's record there, and a checkout without it is refused.
   The page there always links to the old address, for a user whose keys are not across.
4. **Point the old address at the new one:** `GHOSTKEYS_VAULT_MOVED=1 cargo make publish-ghostkeys`.
   Set `GHOSTKEYS_VAULT_MOVED` for every later publish there too, or the page stops pointing to the new address.
   The page first brings the user's keys into the current delegate, then links to the new address.
   It is a link and not a jump, because the user may be in the middle of a backup or a removal.
5. **Change the links** in freenet/web: `donation-success.js` (sends new keys to the vault), `open-link.html` and the Ghost Key pages.

**Never run `fdev website forward` for the vault.**
It replaces the page that gets keys out of older delegates, and removes `delegate-key.json`, which apps read at the old address.
With `--final` that could never be undone.

Later releases go to the new address, always with `cargo make publish-ghostkeys-pq`.
It records the delegate first: one that is published unrecorded strands its keys at the next re-key.
The old page can stay as it is: it brings keys as far as its own delegate, where the new address has every right, and the vault there takes them on from there.
But `delegate-key.json` at the old address then names an older delegate, so publish there too until apps use the pointer record.
`scripts/publish-pointer-records.sh` also compares the record with the vault at the old address (`WEB_CONTAINER_KEY`), so change that before the publishes there stop.

## Ending the old address's rights (proposal, not switched on)

Until the old address loses its rights, whoever forges its key can publish a page there that acts on the keys of anyone who opens it.
The user has to approve each copy of a private key.
**Signing as the user and deleting a key need no approval**, because the vault already has those rights.

To end them, key by key:

1. The vault at the new address exports the key once, and so knows that it has all of it.
   It records that in the delegate, where the page at the old address can see it.
   No request does this yet, so it takes one more re-key.
2. The page at the old address deletes the copies of each key with that record from the delegates before this release (`delete_from_predecessors` does this for a removal).
   No other page can.
3. The vault at the new address sends `RevokePermission` for the old address, to the current delegate and to each older one from this release on.
   It keeps its own rights (`the_new_address_can_revoke_the_old_one_and_keep_its_own_rights`).

This cannot be undone.
After it, a key that did not come across exists only in the user's backup, so it should wait until the new address has been in use for some months, and should skip keys that were never backed up.
Ian decides when, if at all.

Until then, a key that is deleted at the new address can come back: its copy in an older delegate is imported again when the old page is opened.
The vault says so when it asks to confirm.

## When another app moves

A grant belongs to an address, so the user is asked again when the app first uses a Ghost Key at its new address.
A signature names the address of the app that asked for it (`ScopedPayload.requestor`), so whatever checks it must accept the old address and the new one: the old for signatures that exist, the new for those to come.

A contract that checks signatures gets a new key when its code changes, so this is a contract migration, and must be out before the app moves.

**Mail** (checked on Dec 31, 2026)
- `contracts/inbox-v2/src/merge.rs` accepts one address, `WEBAPP_REQUESTOR`, whose comment says that it never changes.
  At a new address, every Ghost Key proof would be ignored, and its message would lose the place that the proof earns.
  It needs to accept both.
- `ui/src/ghostkeys.rs` compares fresh signatures with the app's own address, so it only needs the new one.
- `ui/src/v2/net.rs` repeats the contract's check for tests and the example data, so it needs both.

**Harvest** (checked on Dec 31, 2026)
- Signatures: put the old address in `LEGACY_HARVEST_WEBAPP_CONTRACT_IDS`, and the new one in `contract-id.txt`.
  The checks in `listing.rs`, `backing.rs` and `store.rs` already accept both.
- Store keys: the key that wraps a store's secret is *derived* from a signature that names the address (`common/src/custody.rs`).
  At the new address the vault signs differently, so the old copy cannot be opened there.
  The page at the old address must wrap a copy for the new one before the move.
  A store holds at most `MAX_SCOPES_PER_BACKER` (4) per Ghost Key.
