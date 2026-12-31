//! Synthetic batches only. The fixed COSE profile is in docs/size-receipts.md.
use super::sodium;
use keypaste_cbor::{Decoder, Encoder};
use vault_base::{INVALID, Result, UNSUPPORTED, crypto::sha256};

type Hash = [u8; 32];
pub(super) const MAX_LEAVES: usize = 131_072;

// The codec supports arrays and strings. Exact byte matches restrict tags and maps to one profile.
const SIGN1: &[u8] = &[0xd2, 0x84, 0x47]; // Tag 18, four fields, seven protected bytes.
const PROTECTED: &[u8; 7] = &[0xa2, 1, 0x32, 0x19, 1, 0x8b, 1]; // {1: -19, 395: 1}
const INCLUSION: &[u8] = &[0xa1, 0x19, 1, 0x8c, 0xa1, 0x20, 0x81]; // {396: {-1: [proof]}}
const DETACHED: &[u8] = &[0xf6, 0x58, 0x40]; // Null payload, then a 64-byte signature.

pub(super) fn leaf(data: &[u8]) -> Result<Hash> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(1 + data.len())
        .map_err(|_| UNSUPPORTED)?;
    bytes.push(0);
    bytes.extend_from_slice(data);
    sha256(&bytes)
}

fn parent(left: &Hash, right: &Hash) -> Result<Hash> {
    let mut bytes = [0; 65];
    bytes[0] = 1;
    bytes[1..33].copy_from_slice(left);
    bytes[33..].copy_from_slice(right);
    sha256(&bytes)
}

// RFC 9162 §2.1.1 gives the left subtree the largest power of two strictly below the count.
fn subtrees(leaves: &[Hash]) -> (&[Hash], &[Hash]) {
    leaves.split_at(leaves.len().next_power_of_two() / 2)
}

pub(super) fn root(leaves: &[Hash]) -> Result<Hash> {
    match leaves {
        [] => Err(INVALID),
        [only] => Ok(*only),
        _ if leaves.len() > MAX_LEAVES => Err(UNSUPPORTED),
        _ => {
            let (left, right) = subtrees(leaves);
            parent(&root(left)?, &root(right)?)
        }
    }
}

fn encode(write: impl Fn(&mut Encoder<'_>) -> keypaste_cbor::Result<()>) -> Result<Vec<u8>> {
    let mut size = Encoder::sizing();
    write(&mut size).map_err(|_| UNSUPPORTED)?;
    let len = size.finish().map_err(|_| INVALID)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| UNSUPPORTED)?;
    bytes.resize(len, 0);
    let mut output = Encoder::new(&mut bytes);
    write(&mut output).map_err(|_| INVALID)?;
    output.finish().map_err(|_| INVALID)?;
    Ok(bytes)
}

fn signature_input(root: &Hash, aad: &[u8]) -> Result<Vec<u8>> {
    encode(|e| {
        e.array(4)?;
        e.text("Signature1")?;
        e.bytes(PROTECTED)?;
        e.bytes(aad)?;
        e.bytes(root)
    })
}

pub(super) fn sign_root(root: &Hash, aad: &[u8], seed: &[u8; 32]) -> Result<[u8; 64]> {
    sodium::sign(seed, &signature_input(root, aad)?)
}

pub(super) fn verify_root(
    root: &Hash,
    aad: &[u8],
    writer: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    sodium::verify(writer, &signature_input(root, aad)?, signature)
}

fn check_position(count: usize, index: usize) -> Result<()> {
    if index >= count {
        return Err(INVALID);
    }
    // RFC 9942 §5.2 requires at least one sibling. Verify a singleton as a whole batch.
    if !(2..=MAX_LEAVES).contains(&count) {
        return Err(UNSUPPORTED);
    }
    Ok(())
}

fn inclusion_path(mut leaves: &[Hash], mut index: usize) -> Result<Vec<Hash>> {
    check_position(leaves.len(), index)?;
    let mut path = Vec::new();
    while leaves.len() > 1 {
        let (left, right) = subtrees(leaves);
        if index < left.len() {
            path.push(root(right)?);
            leaves = left;
        } else {
            path.push(root(left)?);
            index -= left.len();
            leaves = right;
        }
    }
    path.reverse();
    Ok(path)
}

pub(super) fn receipt(leaves: &[Hash], index: usize, signature: &[u8; 64]) -> Result<Vec<u8>> {
    let path = inclusion_path(leaves, index)?;
    let proof = encode(|e| {
        e.array(3)?;
        e.uint(leaves.len() as u64)?;
        e.uint(index as u64)?;
        e.array(path.len())?;
        for sibling in &path {
            e.bytes(sibling)?;
        }
        Ok(())
    })?;
    let wrapped = encode(|e| e.bytes(&proof))?;
    Ok([SIGN1, PROTECTED, INCLUSION, &wrapped, DETACHED, signature].concat())
}

fn sibling<'a>(proof: &mut Decoder<'a>) -> Result<&'a Hash> {
    proof
        .bytes()
        .map_err(|_| INVALID)?
        .try_into()
        .map_err(|_| INVALID)
}

fn recover_root(leaf: &Hash, count: usize, index: usize, wrapped: &[u8]) -> Result<Hash> {
    let mut outer = Decoder::new(wrapped);
    let mut proof = Decoder::new(outer.bytes().map_err(|_| INVALID)?);
    outer.finish().map_err(|_| INVALID)?;
    if proof.array() != Ok(3)
        || proof.uint() != Ok(count as u64)
        || proof.uint() != Ok(index as u64)
    {
        return Err(INVALID);
    }
    proof.array().map_err(|_| INVALID)?;
    let (mut position, mut width, mut hash) = (index, count, *leaf);
    while width > 1 {
        // An unpaired last node advances one level without consuming a sibling.
        if position % 2 == 1 {
            hash = parent(sibling(&mut proof)?, &hash)?;
        } else if position + 1 < width {
            hash = parent(&hash, sibling(&mut proof)?)?;
        }
        position /= 2;
        width = width.div_ceil(2);
    }
    proof.finish().map_err(|_| INVALID)?;
    Ok(hash)
}

pub(super) fn verify_receipt(
    leaf: &Hash,
    count: usize,
    index: usize,
    aad: &[u8],
    writer: &[u8; 32],
    receipt: &[u8],
) -> Result<()> {
    check_position(count, index)?;
    let (body, signature) = receipt.split_last_chunk::<64>().ok_or(INVALID)?;
    let wrapped = body
        .strip_prefix(SIGN1)
        .and_then(|b| b.strip_prefix(PROTECTED))
        .and_then(|b| b.strip_prefix(INCLUSION))
        .and_then(|b| b.strip_suffix(DETACHED))
        .ok_or(INVALID)?;
    let root = recover_root(leaf, count, index, wrapped)?;
    verify_root(&root, aad, writer, signature)
}

#[cfg(test)]
mod tests;
