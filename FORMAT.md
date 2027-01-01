# Vault bytes

**Version 1 · Not yet used for real data.** [Architecture](docs/ARCHITECTURE.md) defines commands.

**Stages.** A mark gives the first stage with a rule: **[1]** private vault, **[2]** sync, **[3]** sharing, **[4]** organizations. At the start of a section it holds for the section, elsewhere for the rest of its paragraph or table row. Text without a mark is stage 1. Stage 1 writes the given empty, null or false value for later fields.

**Terms.**

- **Entity:** the identity or organization in the owner record.
- **Individual owner:** the identity that owns a private vault, or an identity in `owners`.
- **Holder:** an identity or entity with a locked copy in an access list.
- **Home:** the first section of a private vault. **First section:** that of an organization.
- **Signed record:** an identity record, owner record, access list or save.
- **Erased version:** its ID stays, its content is gone.

## Encoding

`C(x)` is deterministic CBOR, RFC 8949 section 4.2.1. One value uses all the bytes.
Permitted values are unsigned integers through 2⁶⁴−1, byte strings, UTF-8 text, arrays, maps, booleans and nulls. Map keys are increasing unsigned integers. Maximum depth is 16. A scalar has depth zero. Each array or map adds one.

Square brackets give exact array order, with nulls. Omit an absent map key. Optional arrays cannot be empty. Reserved keys and key 0 are absent. Keys above 17 in a summary or details, and above 8 in a field, are optional data that a writer keeps. Every other structure has only the fields shown.

**Newer content.** The number of positions in a signed record is its version. Known positions keep their meaning. In one chain, a later record of the same type never has fewer. The number of parts in a seal is its [signature method](#a-later-signature-method).
These give **needs newer app**, never damaged:

- **A longer signed record or seal with a valid signature.** In an identity or owner record, it closes the file, or only the section that names it. In a list or save, the reader shows the last save that it understands, and the section cannot change.
- **An item kind above 13 or a field type above 11.** Only that version is marked, and it cannot be replaced. Other items can change. No check is signed. An owner can [go back](#section-access) over it if the reader understands the source.
- **A higher user version, first number of the unlock header or wrap method.**
- **A device list, member row, organization or head row** of a later stage.

- `a + b`: concatenation
- `"text"`: ASCII, no terminator
- `u8, u32, u64`: unsigned, big endian, fixed bit width
- `LP(b)`: `u32(byte length) + b`
- `H(b)`: SHA-256, 32 bytes
- `ID`: 16 bytes, not all zero: derived below, fresh random or an imported UUID in network order. Identity and owner IDs have 32
- `V, S`: 32-byte hashes defined below
- `time`: unsigned seconds since 1970-01-01 UTC

Each block has address `H(stored bytes)` and 1 through 2,097,152 bytes. Signed records, receipts, list tops, recovery boxes, device deliveries, members' locked copies, owners' key copies and objects are blocks. A block list is stored only by a service.

## Protection

Labels are lower-case ASCII. `pad(x)` is `LP(x)` followed by zeros to the smallest multiple of 256 that fits. If `LP(x)` is longer than 16,384 bytes, use multiples of 4,096. A reader checks both.

`AE(k,n,c,x)` is XChaCha20-Poly1305-IETF with a 32-byte key, fresh random 24-byte nonce, associated data `c` and plaintext `x`. The 16-byte tag follows the ciphertext. `D(k,t)` is HKDF-SHA-256 with empty salt, input key `k`, info `t` and 32 output bytes.

```text
lock(k,label,c,x)
    a = D(k, "KPV2 lock " + label)
    b = D(k, "KPV2 check " + label)
    mark = H("KPV2 mark" + b + LP(c) + n)
    result = mark + n + AE(a,n,c,x)

wrap(public,label,c,x)
    (ciphertext,shared) = X-Wing encapsulate(public)
    result = u8(1) + ciphertext
           + lock(shared,label,u8(1) + c + H(public),x)

sign(seed,label,x)
    data = C(x)
    message = "KPV2 sign " + LP(label) + H(data)
    result = C([data, Ed25519Public(seed), Ed25519Signature(seed,message)])
```

A reader checks mark and tag. Signatures use pure Ed25519 with 32-byte seeds.

A signature is valid only if `crypto_sign_verify_detached` of libsodium 1.0.22 accepts it. It refuses a second half `s` not below the group order, a noncanonical public key `A`, and a small-order key or first half.
It reduces the hash `h` modulo the group order. The encoding of `[s]B − [h]A` must equal the first half, without a cofactor. [`signatures.json`](model/examples/signatures.json) has test cases.

### A later signature method

- A seal with three parts uses Ed25519. A later method adds its public key and signature after them. Both signatures must pass.
- Each position for a signing public key has 32 bytes. For a later method, it holds `H(key 1 + key 2 ...)` of all public keys in the seal. All keys come from the 32-byte seed.
- The method starts with a key change. The old key signs the first record that names the new key. An Ed25519 seal alone then names another key and is refused.
- Count the parts first. A reader that does not know the method checks the Ed25519 signature, does not compare the key and gives needs newer app.

Wrap method 1 is X-Wing (ML-KEM-768 and X25519), `draft-connolly-cfrg-xwing-kem-10`, pinned here to `crypto_kem_xwing` in libsodium 1.0.22. Seeds are 32 bytes, public keys 1,216, ciphertexts 1,120 and shared secrets 32.

Fixture: seed bytes 0–31, encapsulation input bytes 0–63. SHA-256 of public key, ciphertext and shared secret:

```text
c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b
351ec305905fa2cd88554c7e1d6a61b8f3c6fdbfdc5ac27568a4c9499e137124
2346ac22902583e940637aae3e669a9f754a63fe7cf2c2b39c1c52c21f94de28
```

## Identity keys

One pair is `[openingSeed, signingSeed]`. Each seed is 32 independently random bytes.
A keyring is `[P, currentPair, earlierPairs]`. Earlier pairs are distinct, newest first. A new identity record can drop pairs that no kept state needs. The identity ID `P` is `H("KPV2 person" + firstSigningPublic)`.

```text
factors = C([passwordBytes, fileBytes, hardwareBytes])
input   = H("KPV2 factors" + factors)
header  = C([1, passes, memoryKiB, salt16, challenge32])
k       = Argon2id-v1.3(input, salt16, passes, memoryKiB, 1 lane, 32 bytes)
U       = "KPB2" + LP(header) + lock(k,"unlock",header,pad(C(keyring)))
codeOpen  = D(code,"KPV2 code open")     an X-Wing seed
codeProve = D(code,"KPV2 code prove")    an Ed25519 seed
R       = wrap(X-WingPublic(codeOpen),"recovery",P,pad(C(keyring)))
delivery = wrap(devicePublic,"device",P,U)      [2]
```

An absent factor is null. At least one is present and none is empty. Password bytes are UTF-8 after NFC. File bytes are the whole file. Hardware bytes are the 20-byte answer of HMAC-SHA1 challenge-response to 64 bytes: the challenge, then 32 bytes of value 32. Another method needs a new first number in the header. The file does not say which factors are required.

Each salt and challenge is random, also without hardware. A new box can keep the challenge. Passes are 3–16. Memory is 65,536–1,048,576 KiB. The header is at most 1,024 bytes and `U` 65,536. The lock in `U` has at least 72 bytes: mark, nonce and tag.

A printed code is two unpadded RFC 4648 Base32 strings separated by a space, in uppercase. A reader accepts any case and refuses nonzero unused bits. The first is the first 16 bytes of `P`. It only finds a record. The second is the random 32-byte `code`. Its two keys match position 5, and it opens the keyring of position 7.

**[2]** A kit proof shows a service that a person has the code. A command makes it for a named service and challenge: `sign(codeProve,"kit",[P,service,purpose,challenge32])`. Service and purpose are texts, such as `sync.example` and `recover`. The service gives a fresh challenge and refuses another name or purpose. The app takes the name from its own connection, so a false service cannot pass on a real challenge.

The signed identity record has label `person` and these positions:

1. `P`
2. Previous identity record hash, null at creation
3. Current signing public key
4. Current opening public key
5. `[X-WingPublic(codeOpen), Ed25519Public(codeProve)]`
6. `H(R)`
7. `H(C(keyring))`
8. **[2]** Device list of `[devicePublic,H(delivery)]`, increasing by distinct public key
9. Home `[V,S]` in the identity's private vault
10. **[2]** Device approval receipt hash or null

The first record signs with its own key. The preceding record's signing key signs each successor. Home and `P` stay fixed. Home has no members. `R` matches position 6. The keyring matches positions 1, 3, 4 and 7. A key change replaces both boxes. A new code replaces both keys of position 5.

A file that accepts a new record deletes earlier recovery boxes and device deliveries.

**[2]** A device delivery matches its signed address and public key. The first record has no devices. A successor adds at most one device and then keeps the keys. Its receipt names the added device, and an issuer with the keys of the record at position 2. Otherwise the receipt is null. While the keys stay, the entries of existing devices stay.

A record has at most 32 devices, a chain at most 4,096 records. Otherwise a removed member could leave unlimited data.

A successor that removes a device or changes the code has two new keys, absent from every earlier record of the chain. A changed factor does too, but no reader can see that. A higher Argon2id cost alone keeps the keys.

Each record after the first is named at position 8 of a new access list in home. Both have the same home, ID and public keys. The record named before is in the chain. A return can name it too. A key change writes this list and the new owner record together. **[2]** [That save decides](#ordering-service) which record counts.

**[3] Named identities.** Member rows, owner rows and invitations name an identity record. Its chain proves that the ID belongs to the keys. While an ID stays listed, its next record is the same or a later one in that chain.

## Invitations

**[2]** `party` is `[ID,signingPublic,openingPublic]`. In an offer, `issuer` and `target` are identity record hashes that give the parties. For a new device, `target` is `[temporarySigningPublic,devicePublic]` and the ID is the issuer's.

`z` is a fresh random 32-byte secret. Its public proof key is `Ed25519Public(z)`.

```text
double(seed,z,label,value)
    a = sign(seed,label,value)
    return C([a,sign(z,label,[H(a)])])

B = [purpose,V,S,issuer,target,role,history,expiry]
package = double(issuerSeed,z,"offer",
    [B,H(x),wrap(targetOpening,"offer",H(C(B)),x)])
proof = double(targetSeed,z,"accept",
    [H(package),x,H(y),wrap(issuerOpening,"accept",H(package),y)])
confirmation = sign(issuerSeed,"confirm",[H(package),H(proof),y,time])
receipt = C([package,proof,confirmation])
```

`x` and `y` are fresh random 32-byte challenges. Each wrapped one has 1,225 bytes. Answers match their hashes. Each signature matches its party or the proof key. Both participants derive that key from their secret and compare. The target checks the issuer's chain. A proof key occurs in only one receipt in the signed history of its section, identity or owner.

| Purpose | Necessary context | Issuer and target |
|---|---|---|
| 0 member **[3]** | `V,S` | Listed manager or individual owner and exact member grant |
| 1 device **[2]** | Home `V,S` | Current identity and new device. Role 0, history false |
| 2 owner **[4]** | `V`, first section `S` | Current individual owner and incoming owner. Role 3, history true |

Before the addition, the issuer is listed with this right and the same ID and keys, possibly by another record.
Each participant's time is less than expiry. A later reader checks only the time in the confirmation.

## Vault owner

An owner record is a signed block with label `owner` over

```text
[previousOwnerHash, random32, kind, ownerID, signingPublic,
 openingPublic, owners, count, receiptHash]
```

The first record signs itself and has null predecessor and receipt. Its hash is `V`. Its owner ID is `H("KPV2 person" + signingPublic)`, also for an organization. Otherwise a vault could claim another person's ID. Each successor has a fresh salt and the preceding entity's signature. Kind and owner ID stay fixed. An entity changes both of its keys or neither. New keys are absent from every earlier record.

Kind 0 is private. Its one owner is the entity, so `owners` is empty, and count and receipt are null. Its newest record has the same ID and public keys as the newest identity record.

### Organizations

**[4]** Kind 1 is an organization with its own keyring, but no factor box and no code. Its owner ID is `P` in that keyring. `owners` is a nonempty array of `[identityRecordHash,H(keyCopy)]`, sorted by distinct ID. Both kinds of public key are unique.

```text
keyCopy = wrap(owner's openingPublic,"organization",
               organizationID + owner's ID,pad(C(organizationKeyring)))
```

The keyring matches the keys in the record.

`C(votes)` lies beside the record. Each vote is a byte string `sign(ownerSigningSeed,"vote",[recordHash])`. A writer sorts votes by signing key. Only valid votes from different keys of the preceding roster count. The first record needs the vote of its one owner. A missing row counts as no votes. Without enough votes, a record is a proposal and never the newest.

**Vote only for keys that you hold.** An owner who stays first opens its own key copy in the record and compares both public keys. Otherwise one owner could keep the new keys alone. An owner who leaves cannot test this. It votes only after every staying owner has voted. A missing vote can mean a false copy.

Count is 1 through the number of owners. Each successor needs at least `max(oldCount,newCount)` different votes from the preceding roster. An addition requires one purpose 2 receipt, at most one per record. Otherwise the receipt is null.

A record that removes an owner, or replaces an owner's keys, has new organization keys.

## Section access

An access list is a signed block with label `access` and these positions:

1. `V`
2. Owner record hash in this vault's chain
3. Previous access list hash or null at creation
4. Save hash immediately before this change or null at creation
5. Fresh random 32-byte salt
6. Owner's locked copy for the keys in position 2
7. **[3]** Zero to 256 member rows, increasing by identity ID
8. Member receipt hash. **[1]** In home: hash of a new identity record. Otherwise null
9. **[4]** True in the organization's first section. **[1]** False in every other list. Fixed
10. Hash of the save used to go back, otherwise null
11. History limit, 1 through 1,000. Initially 10. Only the entity changes it, by a command

The first signed list's hash is `S`. The owner signs this list.
A later list with the same owner record has the entity signature. **[3]** An individual owner can also sign it. So can a manager of the preceding list who is still a manager, with its key in the new list. **[1]** A later owner record requires the new owner's signature on the list and the signed succession above.

**Not renewed.** A section that names an earlier record than `"O"+V` is not renewed. So is a home that does not name the newest identity record, unless it is the first. It can be read, and only a renewal changes it. If the [remembered value](#sqlite-file) has the newest owner record, such a section is exactly at its remembered save. Otherwise it is refused.

Going back requires the entity signature. It can also renew the section. **[4]** In the first section it keeps the same owner record. **[1]** Its source is any kept save from the [retention point](#owner-check) through the predecessor. The signer opens the source, except when [giving up](#give-up). Each current version of the source, also of several, is written again with the same content and a new version ID. Each bookmark keeps its value from the newest save that opens it. One that is not in the source starts again at step 1 without history.

**[3]** Every section except an organization's first section starts without member rows. There each new member requires one purpose 0 receipt with the same record, role and history. Its issuer signed this list personally, never with the organization's key. A list has at most one receipt. Otherwise position 8 is null. A role change or new keys need no receipt.

**[3]** When going back, each row is a preceding row with a fresh copy. An omitted row removes a member.

**[4]** The organization signs the list of its first section. Its rows are exactly the owners' records as managers, also after going back. Position 8 is null, because the owner record has the receipt. The service [decides](#ordering-service) which section is first. A renewal never lists a removed owner.

**[3]** A member row is `[identityRecordHash, role, history, H(copy)]`. IDs and keys are unique across holders, including the owner. Role 1 is reader, 2 editor and 3 manager. The history flag is true for editors, managers and the owner.

Each list uses independent fresh 32-byte current and history keys. All copies use the same keys. The history key is present exactly when the holder has history.

```text
context = V + salt + holderID + u8(1 for history, 0 otherwise)
copy    = wrap(openingPublic,"section",context,currentKey [+ historyKey])
```

A copy is 1,257 bytes with history and 1,225 without it. **[3]** If it does not open, the holder keeps the last save that opened.

## Save

The signed array with label `save` is
`[S, revision, previousSaveHash, listHash, currentTopHash, historyTopHash, check]`.

Revision 1 alone has a null predecessor. Its list hash equals `S`. Every later revision adds one to its predecessor in the same section. A save keeps that list or introduces its direct successor. The successor's positions 3 and 4 then equal the preceding save's list hash and save hash. A reader checks back to creation, also for used proof keys.

A save has one accepted successor. The file transaction chooses it, or with sync the [ordering service](#ordering-service). Any other save on the same predecessor is a draft.

**[2]** A draft is joined only if its signer has the same ID and key in each later list. The identity itself can join its own draft under its replaced key, and signs the result with its current key. Checks in a draft are skipped.

The signer of a new list also signs its first save. For an unchanged list, an individual owner signs. **[3]** An editor or a manager in the list can also sign. **[1]** The two top blocks are

```text
lock(currentKey,"current",S + listHash,pad(C(currentEdge)))
lock(historyKey,"history",S + listHash,pad(C(historyEdge)))
```

A new list locks both edges again and keeps the objects. A pointer is `[address, objectKey]`, two byte strings of 32 bytes. An edge is null if empty, or `[rowCount,pointer]` with count 1 through 4,294,967,295.

### Owner check

A check is a save with `true` at position 7, otherwise null. It has the same list and tops as its predecessor. Its signer is an individual owner in the owner record of that save. It covers all earlier saves and itself.

The signer opens its own copies, for an organization also the key copy. It opens each save after the retention point and compares it with its base. Every current value and file of the newest save must open. It opens each value and piece once. Many pointers to one large block can make a check slow. It first confirms [every loss](docs/ARCHITECTURE.md#owner-checks). **[4]** In the first section it starts at its own last check, or at the first save that names it.

**Retention.** The retention point is the last check in the section, or the first save without a check. **[4]** In the first section, it is the lowest last check of all current owners. For an owner without a check, the first save that names the owner counts.

**Keep set.** Cleanup keeps exactly:

- every signed record and receipt in the chain of each `head` row, and those that they name;
- the recovery box and device deliveries of the newest identity record;
- **[4]** the key copies of the newest owner record, and of those that kept saves of the first section name;
- for each section, all blocks that a save from the retention point through the head reaches, with its locked copies. **[3]** A holder starts at the first of these saves whose list names it. Several keyrings keep what any of them needs;
- **[2]** for each draft, all blocks from the save on which it started.

**Each section apart.** If damage or newer content hides what a section needs, its blocks stay, and nobody can tell which these are. Damage in an older kept value does this too, because it can hide a file. So cleanup then deletes only blocks that open as content of an earlier save of another section. An address that is only named does not count. Locked copies do not count.

### Give up

An owner can drop a part that never opens, after confirming [this loss](docs/ARCHITECTURE.md#owner-checks).

**Part of a section.** This is a return whose source is the predecessor, which need not open. Each item takes its content from the newest kept save that opens it, or else from the newest earlier version that opens. Otherwise it becomes a deletion. Unnamed items, damaged history pages and earlier versions that do not open are left out, so cleanup can continue. If no kept save of home or a first section opens, its next save is empty.

**A whole section.** Use this if the section is refused or none of its kept saves opens. One transaction deletes its bookmark and its `head` rows. This deletion is the signed proof, so a remembered point of that section is not missing. Going back in home keeps it. Home and a first section cannot be given up as a whole. **[3]** A member does this only in its own file. In the same way, it can leave a shared section that still opens. Nobody is told and the member stays listed, so the app must tell the owner. **[2]** If another device still has the section, its next save writes the bookmark again.

## Comparison with the save before

For the first save under a list with position 10, the **base** is the source. For every other save it is the predecessor. **[3]** Without history keys, only rule 1 can be tested. **[1]**

1. Each item ID of the base stays in the current tree. A deletion is a version without content.
2. Each version ID of the base is still current, earlier or erased. Its two pointers do not change. An earlier or erased ID never becomes current. An erased ID stays erased.
3. Put all IDs of an item that are not current in decreasing order, including erased ones. An ID that is earlier in the base can become erased only after the history limit of this save's list. An ID that is current in the base cannot become erased in this save. An ID that is new in this save can already be erased.
4. Sort the new IDs of an item. Each step is at most one more than the largest step before it, starting from the base. A new item starts at 1.
5. After going back, each current version ID of the base goes to history. An item or version can be missing then. The reader lists it as given up. What stays follows all other rules. An item that the source does not have is new, unless damage in the source can hide it.
6. If anything of an item changed, every earlier version after the history limit was current in the base.

**On opening,** a reader follows the bases from the head to the retention point and compares each save with its base. If one fails, neither it nor a save based on it is used. The reader shows its base, and the section cannot change until an owner goes back. If damage prevents a comparison, the reader says so and shows the head.

**[2] A device that is behind** verifies all signatures and the order. If they are right, it takes the save. It then compares in the same way. This decides only what is shown and whether the section can change. **[3]** If the holder's copy of an earlier list was false, it starts at the list after it. **[2]** Then it lists each item ID of its own last save that is gone.

### Joining a draft

**[2]** Join only items that the draft changed since its own starting save.

1. Unite the current versions. Exclude IDs that are earlier or erased on either side.
2. Unite the histories. Refuse different content for one ID. Erased IDs stay erased, with two exceptions. A version that is current in the accepted save goes to history. A version that only the draft erased stays if it is in the accepted save and inside the current limit.
3. Keep all competing versions. A choice creates one version that replaces exactly the reviewed versions.

A joined version keeps its ID and gets new object keys.

## Ordering service

**[2]** The service holds no key. It checks signatures, rights and order, and accepts one successor of each save. After a lost reply, the same bytes are accepted again.

A save comes with block lists. Each part is a seal with label `blocks` by the signer of the save:

```text
[S, saveHash, part, parts, added, dropped]
```

Parts count from 1. `added` names every block that this save needs and its predecessor did not, with signed records and receipts. In a first section these include the key copies. `dropped` names only blocks needed so far. No address is in both. The parts give first all of `added`, then `dropped`, each in increasing order. Each part except the last has 60,000 addresses.

- It accepts a save only with every part and needed block.
- Only a check can drop blocks: those outside its keep set. It never drops a signed record or receipt.
- A new identity record replaces the boxes and deliveries of the one before.
- **The service counts needs for each section and identity.** It deletes a block only when none needs it. Otherwise one account could delete the blocks of another.

The first identity record and its boxes go with the first save of home, votes with the save that first names their record.

**One order for records.** An identity or owner record counts only through the accepted save that first names it, in home or in an organization's first section. Otherwise a stolen old key could sign a rival. Thus a key change includes home, with a return if home does not open. The first accepted section of a vault is its home or first section. **[4]** The service refuses `true` at position 9 in any other. **[2]** It also refuses a save of another section that names an older owner record than this one.

**An identity has one home.** After that home is accepted, the service refuses any other first record or home for this ID. Otherwise a thief with the first key could take its place.

**[3]** A new or changed row names the identity record that counts now: the one that the accepted home save names, or the first one sent with home. Without an accepted home, only a first record can be named. A row is changed if its identity record, role or history flag differs from the preceding list. A new locked copy alone is not a change. An unchanged row can name an earlier record.

**Key or access change.** Change the file only after acceptance. For a key change, send home first. After a lost reply, the accepted identity record gives the new keys through its boxes.

## List tree

An object has a new random 32-byte key for each creation. Its bytes are

```text
"KPV2" + n + AE(objectKey,n,"KPV2 object" + S + u8(kind),pad(content))
```

The pointer's position gives the kind: 1 current node, 2 summary, 3 details, 4 file, 5 piece, 6 history node, 7 history page. Content is `C(value)`, except for a raw piece.

A node is a map:

1. Depth `d` from 0 through 16
2. First `d` half-bytes of `H(itemID)`, high half first, in `ceil(d/2)` bytes. An unused half is zero
3. Leaf: 1–64 rows in increasing item ID order
4. Branch: 16 edges for the next half-byte 0 through 15. At least one is nonempty

The root has depth zero. All rows match the path. A count is the leaf length or sum of child counts, with deletions. The encoded node limit before padding is 11,264 bytes. A leaf above the count or byte limit splits on the next half-byte. A reader does not refuse a tree that could be smaller.

A current row is `[itemID, versions]`. Versions are 1–16 triples in increasing version ID order. A live triple is `[versionID, summaryPointer, detailsPointer]`. A deletion is `[versionID,null,null]`. More than one triple with any live value is a clash.

A version ID is `u64(step) + random16`. The first step is 1. Each change uses one more than the largest step of that item in the base, counting current, earlier and erased IDs.

## Items

Summary and details are maps. A text can be empty. Plural texts are arrays. Folder and project IDs refer to this section.

| Key | Summary | Details |
|---|---|---|
| 1, 2 | Item ID, version ID of the row | The same |
| 3 | Item kind number | Array of field maps |
| 4 | Title text | Array of `[fileID,nameText,filePointer]` |
| 5 | Site texts | Notes text |
| 6 | Username texts | Array of `[fieldID,formerNameTexts]` |
| 7 | Tag texts | Text: the app that wrote this version |
| 8 | Folder item ID | Imported values without another place: map of numbers from 1 to text, bytes or numbers |
| 9 | Array of `[fieldID,nameText,type]` | Previous folder ID |
| 10 | Has files, true | |
| 11–14 | Creation, change, expiry and trash time | |
| 15 | Position, unsigned: sort order, then by item ID, absent last | |
| 16 | Project item ID | |
| 17 | Texts: IDs of this item in other systems | |

Keys 1 and 2 and summary 3 are necessary. Empty cells are reserved. Summary 9 matches details 3 in order, IDs, names and types. Summary 10 exists exactly when details 4 exists. IDs of fields and files are unique within their item. Former names are not empty. Details fit in one block.

A field is a map:

1. Field ID
2. Name text
3. Type number
4. Text or bytes. Absent for a link
5. Hidden, true. Optional, as 7 and 8
6. Only and always for a link: `[S,itemID,fieldID]`. The field ID is null for the whole item
7. Text: who issued the value
8. Text: ID of this value in another system

Item kinds 0–13 in order are blank, login, API key, database, server, note, card, identity, SSH key, Wi-Fi, folder, project, environment and section bookmark.

Field values are text, except where bytes are named:

- web address, email, text and note: as entered. Secret: text, or bytes if it is not text
- date: `YYYY-MM-DD`. Checkbox: `true` or `false`
- one-time code: an `otpauth://` address
- passkey: bytes `C([rpIDText, credentialID, userHandle, privateKey])`, with the key as PKCS #8 in DER
- private key, certificate: PEM, or bytes in DER

Another form is shown as it is, not as damage.

A bookmark is an item of kind 13 in home. **[4]** An organization keeps its bookmarks in its first section. **[1]** Elsewhere this kind has no effect. Details 8 contains `{1:V,2:S,3:acceptedRevision,4:acceptedSaveHash}`. Its item ID is the first 16 bytes of `H("KPV2 bookmark" + S)`. There is no self-bookmark. The section has at least this revision, with this hash at it. One transaction writes a new section and its bookmark. Each check raises the bookmark. Check home last. **[2]** Raise it only after the service accepts that save. If two devices raise one bookmark, every current version with content counts, also beside a deletion.

A section without a readable bookmark opens as **not confirmed by home**. Its next save writes the bookmark. A home bookmark names only a section with a copy for that identity.

At most 256 fields, files, sites, names or tags per array. Each name, title, external identifier, site, username or tag is at most 4,096 UTF-8 bytes. The encoded summary is at most 262,144 bytes.

### Attachments

Kind 4 holds `[fileID,size,piecePointers]`. Size is 0 through 2³⁰ bytes. Kind 5 holds raw pieces of 262,144 bytes, the last with the remainder. An empty file has none. Piece addresses are distinct. Otherwise a small record could fill a reader's memory.

## History

Each history leaf row is `[itemID,pointerToFirstPage]`. The current tree has the item, even after deletion.

A page is a map:

1. Item ID
2. Up to 1,016 earlier triples in decreasing version ID order
3. Up to 1,024 erased version IDs in decreasing order
4. Pointer to the next page, if more erased IDs

The first page can be empty. Other pages have an empty array at key 2 and at least one erased ID. Erased IDs decrease across pages. All IDs of an item are unique.

## SQLite file

One closed `.vault` file holds one identity: a SQLite 3 database in rollback journal mode, without a side file. Application ID is `0x4B505632`, user version 2 and page size 4,096 bytes. The schema has only these statements, stored without the final semicolon.

```sql
CREATE TABLE block (hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL) STRICT;
CREATE TABLE head (name BLOB NOT NULL PRIMARY KEY, value BLOB NOT NULL) STRICT;
```

Each block row has `hash = H(data)`. All head names:

- `"P"`: identity record hash
- `"U"`: factor box. **[2]** Device delivery for a device copy
- `"O"+V`: newest known owner record hash of each vault
- `"S"+S`: accepted save hash of each section
- **[2]** `"D"+S`: last local save hash, if it has unsent edits
- **[4]** `"N"+recordHash`: `C(votes)` of each organization record

A backup contains the whole [keep set](#owner-check), and its head `"U"` starts with `"KPB2"`. **[2]** In a device file its hash matches an entry at position 8 of `"P"`'s record.

**Remembered value.** The caller keeps `C([identityRecordHash, owners, sections])` outside the file. `owners` is an array of `[V,ownerRecordHash]`, `sections` of `[S,revision,saveHash]`, in increasing order. On opening, each remembered record is in the file's chain. Each remembered revision has the same hash. A new value takes over only what these checks and the signed chain accept. A part that is refused, missing or damaged keeps its old entry. Only a section that home [gave up](#give-up) loses it.

## Invalid content

Each fault closes only what its row names.

| Fault | Result |
|---|---|
| SQLite schema, head name, identity record or the private vault's owner record | The file is refused |
| Unlock box or recovery box | That way in is closed, the other one opens. A key change replaces the box |
| **[4]** The owner record of another vault | The sections of that vault are refused |
| A signed record of a section, its remembered or bookmark point, or a missing head | The section is refused or missing. A received save is refused and the accepted one stays |
| No readable bookmark for a section | Not confirmed by home |
| A list top | The section does not open. An owner can go back |
| **[3]** The locked copy of one holder | The section does not open for that holder |
| **[4]** One owner's key copy | That owner cannot renew. Another owner writes a new owner record |
| The [comparison](#comparison-with-the-save-before) | No value of that save is used. An owner can go back |
| A list node | Its prefix is shown as damaged. Items there cannot change |
| A history page, a history row without a current item, or a version ID in two places | That item's history is damaged. Its current values open, but the item cannot change |
| An item or file: its block, a limit or any rule in Items | That version is damaged. A new version or deletion can replace it |

A wrong count in an edge damages the node that it points to. After damage to a node or current version in home, the list of sections can be incomplete.

## Examples

[`model/examples`](model/examples) has six vaults and thirteen damaged copies. [`expected.json`](model/examples/expected.json) gives inputs and results. Bytes start with `hex:`. A long value is given by its length and SHA-256. Results are `damaged`, `missing`, `not allowed`, `needs newer app`, `older than last seen` and `does not match last seen`. Other texts are warnings. [A script](model/make_examples.py) makes the files. [Another](model/open_examples.py) opens them with the reader only.
