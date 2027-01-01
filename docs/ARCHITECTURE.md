# Vault architecture

**Version 1 · Not yet used for real data.** [Exact bytes](../FORMAT.md)

A vault has one owner and one or more sections. The owner is an identity or an organization. An identity is a person, an app or a build runner, with its own keys, unlock box, recovery code and file. A person's work identity is a separate identity. A section contains items.

The engine has no network, clock, log, user interface or hardware access. [`vault`](../src/vault.rs) is its interface. Stage 1 is a private vault for one person on one computer. [Later stages](../FORMAT.md#vault-bytes) follow.

```text
Identity keys → named copy in the section access list
                         ├─ current key → current list → items → files
                         └─ history key → earlier versions and files
```

Each section has its own random keys. The owner always has a copy of both. Each holder loads only its own copy. A reader opens current items and optionally history. An editor also saves. A manager also changes membership. Only an owner can go back or sign a check.

## Commands

A handle is temporary access to an open vault or section. Times, key file bytes and hardware answers come from the caller. A save point is a section ID, revision and save hash. Unlock and take changes need the last known points, or an explicit first use on this device.

Every command can give locked, not allowed, missing, damaged, too large, busy, storage failure or needs newer app. **Damage in one place is reported and never blocks another.** Only the check and cleanup of that section wait, until an owner repairs or gives up the part. `P` means last known save needed, older than last seen or does not match last seen. `W` means out of date or maybe saved. `I` means invitation not proven or invitation expired or used.

The state is **not checked by owner** until a check covers the save. In an organization's first section, every owner's check must cover it.

| Command | Necessary input | Result | Other errors |
|---|---|---|---|
| Create | Factors, cost, storage, then the typed code | Recovery code, then vault and home | did not open, maybe saved |
| Unlock | File, factors and optional device key, or recovery code, points | Challenge on request, or handle, points | P, did not open |
| Open section | Section ID, full unlock for owner keys | Section handle, point | did not open |
| Lock | Handle | Keys cleared | |
| List sections | Vault handle | Expected IDs, points, check states | P |
| List items | Section | Names, usernames, sites, tags, kinds, dates, clashes. No secret | |
| Read one value, read file | Item, version, field or file IDs | Value or bytes | clash |
| Show history | Item | Versions, erased IDs | |
| Save changes | Edits, reviewed versions, a source for each file | New versions | W, clash |
| Move item | Source version, destination section in the same file | New item without folder or project, source deleted | W, clash |
| Create section | Vault | Section ID, first save | W |
| Create invitation | Purpose, target's identity record or device keys, rights, time, expiry | Secret and package | I |
| Accept invitation | Recipient keys, package, secret, time | Proof | I |
| Confirm invitation | Package, proof, secret, time | Added member or device | W, I |
| Show who has access and who added them | Section | Grants and signed additions | |
| Change role | Member, role, history flag, newer identity record | New list | W |
| Remove accounts | Exact member IDs | New list and keys | W |
| Check new keys | Owner, point, then the confirmed loss | Deleted and erased counts, undone saves, parts given up, old values that do not open, then signed check or failing places | out of date |
| Give up | Owner, section or damaged part, then the confirmed loss | What is lost, then a save without it | out of date |
| Go back to an earlier version | Owner, kept save, members to remove | New save and keys, undone saves | W |
| Change owners | New roster, count, proofs, votes | Proposal or signed rule, sections left to renew | W, I, more owners must sign |
| Change password, factors, cost or code | Unlock of each identity, replacements, typed new code | New keys and boxes, identities and sections not done | W, did not open |
| Check new code | Waiting key change, typed code | Yes or no. Nothing opens | did not open |
| Prove the code **[2]** | Code, service name, purpose, challenge | Kit proof | did not open |
| Change history limit | Owner, section, 1 to 1,000, initially 10 | New list | W |
| Leave a shared section **[3]** | Member, section | Removed from this file only. The app must tell the owner | W |
| Clean up | File | Deleted block count, sections that wait | |
| Remove device | Device public key | New keys, sections waiting for a manager or owner | W |
| Give changes | Starting and accepted points | Signed chain and locked blocks | P, out of date |
| Take changes | Records, blocks, points | Accepted points, revised drafts, clashes | W, P, clash, I, more owners must sign |
| Compare with last seen save | Point | Match or extension | P |
| Back up | New destination, unlock material | Verified portable file | did not open, maybe saved |
| Mend | Opened backup | Count of damaged blocks replaced by good copies | |
| Restore | Backup, new destination, its factors or code, points | Separate file, older sections | did not open |
| Check vault | Sections | Failing places, also of the database | |

## Opening

Verify the identity record and keyring. The factors need only the unlock box, the code only the recovery box. Report damage to the other. A device copy requires the device key and all selected factors. On request, return the challenge first. Give the same failure for any wrong combination.

Refuse a file older than the [remembered value](../FORMAT.md#sqlite-file). Several processes join their values, because overwriting could lower a point.

An opening compares every save since the last check. Thus the app checks and cleans up regularly.

Home bookmarks identify the expected sections and minimum points. Without one, a section opens as not confirmed by home. Show that before a save, because the save writes the bookmark. [Invalid content](../FORMAT.md#invalid-content) says what opens beside a fault.

**One rule for exposed keys.** Removal of a device, or a new password, factor or code, always replaces the identity's keys. In a private vault, one transaction changes the identity record, owner record, boxes and every section that opens. The command returns the others as not done. These can only be read until the owner goes back there. Keep earlier keys while a kept state or draft needs them.

With shared sections, it changes each section that the identity owns or manages. The others wait for a manager or owner, who lists the newest identity record. Until then the old keys still work there.

**Work identity.** The factors lock its box, never the private keys. If a key file is its only factor, never store that file in the private vault: the private code would then lead to the work box. A changed factor locks both identities' boxes again. The command returns each identity that is not done. Two files with one challenge open with one hardware touch, but this shows that they belong together. Separate challenges need one more touch.

**Recovery code.** A new code waits in memory until the person types it. The command tries it against the new box. If it fails, nothing is written. An old code still works. Give and take changes never accept or return a code.

**[Stage 2]** The newest identity record and its boxes accompany every exchange between devices of one identity. Before a device replaces its old box, it locks its drafts with the new keys. [Home's accepted saves](../FORMAT.md#ordering-service) decide which identity record counts. A device that syncs changes keys only when the service accepts the change.

## Changes

**Nothing disappears unseen.** Each holder [compares a save with the one before it](../FORMAT.md#comparison-with-the-save-before), also on opening.

Move item creates a new item ID and new object keys. One transaction saves the destination and deletes the source. Source history keeps the old value. **[Stage 2]** With a service, delete the source only after the destination save is accepted.

**Offline edits.** Verify each signature on its original list. Require the same signer and continuous editing rights through the current list. Then [join the draft](../FORMAT.md#joining-a-draft). Both values of a clash stay until someone chooses. The other one stays for one more change.

**Refused and undone work.** Keep refused drafts on the device. An editor can save values from them, or from undone saves, as its own edits.

**Erasing a secret.** A deletion keeps earlier values up to the history limit. To erase the last one, save more deletions until they fill the limit, then check and clean up.

Give changes never includes drafts, keys or a factor box outside its device delivery.

**[Stage 2]** An [ordering service](../FORMAT.md#ordering-service) accepts one successor of each save and opens nothing.

## Access

Use [one exchange](../FORMAT.md#invitations) for members and devices. Keep the secret separate from the package. Save receipt and grant together. An owner invitation also needs the owner votes.

A list names [identity records](../FORMAT.md#identity-keys), which prove who holds the keys. Take the record from the service, which [knows the accepted one](../FORMAT.md#ordering-service).

Removal takes exactly the named IDs.

A removal changes the list, both section keys and the save together. Show whom the removed person added, and let the owner name them too. An offline copy still opens what it held.

### Organization

The first section holds the directory. Only owners open it, each with its own keys. Each owner record holds [a copy of the organization's keys](../FORMAT.md#organizations) for every owner. Thus damage in the first section never stops a renewal. Owner changes need the [recorded number of votes](../FORMAT.md#organizations). An owner votes only after its own copy of the new keys opens. One owner still reads everything. If the count equals the number of owners, one lost owner freezes the roster permanently.

**Removing an owner.** One transaction writes the owner record with new organization keys and the first section. Then each other section gets new keys. A removed owner who is also a member loses those rows. Then that person's code, keys and old copies open nothing saved afterwards.

If this stops halfway, each other section is [not renewed](../FORMAT.md#section-access): readable, but holders who know the new record refuse a save there. Any remaining owner resumes: open the own key copy and renew.

**An owner who lost everything** recovers the identity with the own code and changes its keys. Then an owner record names the new identity record and new organization keys, and each section is renewed.

The accepted first-section save decides which owner record counts. A dishonest service that helps a removed owner can still mislead a newcomer, who has no earlier save point. Whoever adds someone gives them the newest point.

## Owner checks

**One check covers everything before it, and itself.** An owner opens its copy and each save since the last check. It sees and confirms each loss, so cleanup continues. Only an older value that does not open still holds it back, until someone repairs it, the owner gives it up or it leaves the history. In an ordinary section any one owner is enough. In the first section each owner confirms its own copies. A check says nothing about a member's copy. 

**Going back.** The source is any kept save that the owner can open. Copy it into a new save with new section keys and version IDs. Keep today's members, except those removed, and today's bookmarks. An edit made on an undone save then appears as a clash. The next check lists each undone save with its signer and changed items.

**Giving up** keeps [everything that opens](../FORMAT.md#give-up), but nothing that going back undid. First mend from a backup. Show the number of unnamed items, each older or lost value, each lost history, each earlier version that does not open and each damaged earlier save. Nothing is written until the owner confirms this. [A section that was given up](../FORMAT.md#give-up) leaves a signed deletion.

## Local file

Reject side files on import. Use defensive SQLite, trusted schema off, no extensions or memory mapping, and a 3 MiB row limit. Check schema, version, cost and size before decoding. Only import, backup, restore and check vault test the whole database.

Use DELETE journaling, EXTRA synchronization, secure deletion and full filesystem sync. One immediate transaction compares heads, writes blocks, updates heads and verifies. It reads each file from its source piece by piece. If the commit is uncertain, return maybe saved.

A backup is a new file with the factor box. Reopen it. Cleanup keeps the [keep set](../FORMAT.md#owner-check).

**Restore** never replaces or joins a file. It makes a separate file, which opens with the password or code of its time. First show what is older than the remembered value. Two continued copies cannot be joined.

## Limits

Platform key erasure, conversion, physical cleanup, real hardware keys and power loss remain unverified. An older copy of a file opens with its older password or code. A false value with good signatures can pass. A thief with the current keys can change them before the owner does. Then only an older copy still opens for the owner. A service sees identity IDs, roles, public keys, sizes, times and which blocks are new or dropped. It can show two devices different saves, until they compare points. With a thief's help, it can give a false identity record. Signatures do not resist a quantum computer, but [a later method](../FORMAT.md#a-later-signature-method) can follow. An editor can pause a section with one bad save until an owner goes back. Someone who can change the file can add a longer record, which gives needs newer app. On first use, nothing shows whether an old key changed a section that is not renewed. A manager can give a member a false copy, as it can also remove that member. The member sees who signed it, and any manager or owner repairs it. People in a section see each other's past keys and number of devices. If no owner's copy of the organization's keys opens in any file or backup, no section can be renewed.

Run `python3 -B model/run.py` with SQLite 3.37+ and libsodium 1.0.22. Each paired test removes one protection and shows the harm.
