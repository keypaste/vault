#ifndef VAULT_SCOPED_H
#define VAULT_SCOPED_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI 1 for Scoped vaults. Pending security review. Use invented data in a trusted process.
 * All byte buffers are disjoint, valid for the entire call and explicitly sized.
 * Text is UTF-8 without a terminator. Use absolute local paths in trusted private directories.
 * Only input bytes need to be initialized. Buffers cannot overlap, even for edits.
 * Lengths must fall within the limits below. Oversized buffers are never accessed.
 * Pass raw bytes for IDs, keys, passwords and values. No string conversions for secrets.
 * A nonzero status is a failure. No handle grants application permission. */
enum {
    VLT_OK = 0, VLT_INVALID = 1, VLT_LOCKED = 2, VLT_STALE = 3,
    VLT_MISSING = 4, VLT_AMBIGUOUS = 5, VLT_SMALL = 6, VLT_AUTH = 7,
    VLT_IO = 8, VLT_LIMIT = 9, VLT_CONFLICT = 10, VLT_DIRTY = 11,
    VLT_BUSY = 12, VLT_JOURNAL = 13, VLT_UNCERTAIN = 14, VLT_INTERNAL = 15
};
enum {
    VLT_PIN = 64, VLT_SCOPE = 112, VLT_SELECTION = 96,
    VLT_MAX_PATH = 32768, VLT_MAX_TERM = 4096, VLT_MAX_BYTES = 8388608
};

uint32_t vlt_abi_version(void);

/* Open one group in an existing owned vault. vlt_open takes the directory path.
 * vlt_open_file takes the path to a single package file. Neither creates a vault.
 * scope = owner[16] || vault[16] || group[16] || trusted root pin[64].
 * A pin is the raw SHA-256 packet address followed by the 32-byte writer key.
 * The caller supplies a nonempty password. The engine clears its mutable buffer.
 * An obsolete root pin returns VLT_STALE. A failed open clears the handle.
 * Use the Rust API for enrollment, multi-factor unlock and device grants. */
int32_t vlt_open(const uint8_t *path, uint32_t path_len, const uint8_t scope[VLT_SCOPE],
                 uint8_t *password, uint32_t password_len, uint64_t *handle);
int32_t vlt_open_file(const uint8_t *path, uint32_t path_len, const uint8_t scope[VLT_SCOPE],
                      uint8_t *password, uint32_t password_len, uint64_t *handle);

/* Select a field on one unique live record for an initial, explicit lookup.
 * selection = owner || vault || group || record || revision || field (16 bytes each).
 * An obsolete selection returns VLT_STALE on a saved handle.
 * Preserve stable IDs for later use. Never find a replacement by name after an error. */
int32_t vlt_find(uint64_t handle, const uint8_t *term, uint32_t term_len,
                 const uint8_t *label, uint32_t label_len, uint8_t selection[VLT_SELECTION]);

/* Resolve the same owner, vault, group, record and literal field by ID at the
 * handle's saved root. Only the revision can change. Failure clears current.
 * The prior revision must be nonzero. Refresh does not prove ancestry, advance
 * a root pin or authorize use. Recheck permission before accepting a change. */
int32_t vlt_refresh(uint64_t handle, const uint8_t saved[VLT_SELECTION],
                    uint8_t current[VLT_SELECTION]);

/* Read one saved literal. VLT_SMALL reports the required byte count with no prefix.
 * Output is cleared on entry. After success the caller must clear its own copies.
 * On other failures written is zero. A null out pointer is allowed only at zero capacity. */
int32_t vlt_read(uint64_t handle, const uint8_t selection[VLT_SELECTION],
                 uint8_t *out, uint32_t capacity, uint32_t *written);

/* Stage a single literal edit. Clears the input. Replacement clears the field's
 * supplier and supply time even for identical bytes. Search terms stay unchanged,
 * including search usernames when editing UserName. The new selection becomes usable
 * only on save. Find, refresh, read and edit refuse a handle with a staged edit. */
int32_t vlt_edit(uint64_t handle, const uint8_t selection[VLT_SELECTION],
                 uint8_t *value, uint32_t value_len, uint8_t draft[VLT_SELECTION]);

/* Persist both pins atomically outside the vault before returning 0. Any other result cancels
 * publication with VLT_JOURNAL and leaves the draft ready for retry.
 * A clean save returns the current pin without calling the required callback.
 * The pointers expire on return. Never unwind or re-enter this handle.
 * Serialize publishers for one vault. On VLT_UNCERTAIN retain both pins, lock,
 * then reopen against the retained candidates before accepting either one. */
typedef int32_t (*vlt_journal_fn)(void *context, const uint8_t base[VLT_PIN],
                                  const uint8_t candidate[VLT_PIN]);
int32_t vlt_save(uint64_t handle, vlt_journal_fn retain, void *context, uint8_t pin[VLT_PIN]);

/* Discards any draft. Retry VLT_BUSY after the outstanding call returns. */
int32_t vlt_lock(uint64_t handle);
int32_t vlt_clear(uint8_t *buffer, uint32_t length);

#ifdef __cplusplus
}
#endif
#endif
