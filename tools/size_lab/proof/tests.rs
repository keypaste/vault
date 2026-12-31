use super::*;

const SEED: [u8; 32] = [7; 32];

#[test]
fn rfc9162_seven_leaf_tree_and_paths() -> Result<()> {
    vault_base::crypto::init()?;
    let leaves = (0..7).map(|i| leaf(&[i])).collect::<Result<Vec<_>>>()?;
    assert_eq!(leaves[0], sha256(&[0, 0])?);

    // RFC 9162 §2.1.5 names the three bottom pairs g, h, i and their parents k, l.
    let pair = |left: Hash, right: Hash| sha256(&[&[1][..], &left, &right].concat());
    let g = pair(leaves[0], leaves[1])?;
    let h = pair(leaves[2], leaves[3])?;
    let i = pair(leaves[4], leaves[5])?;
    let k = pair(g, h)?;
    let l = pair(i, leaves[6])?;
    assert_eq!(root(&leaves)?, pair(k, l)?);
    assert_eq!(inclusion_path(&leaves, 3)?, [leaves[2], g, l]);
    assert_eq!(inclusion_path(&leaves, 6)?, [i, k]);

    let writer = sodium::writer(&SEED)?;
    for count in 2..=leaves.len() {
        let batch = &leaves[..count];
        let aad = [count as u8];
        let signature = sign_root(&root(batch)?, &aad, &SEED)?;
        for (index, hash) in batch.iter().enumerate() {
            let bytes = receipt(batch, index, &signature)?;
            verify_receipt(hash, count, index, &aad, &writer, &bytes)?;
        }
    }
    Ok(())
}

#[test]
fn fixed_cose_encoding_and_signed_bytes() -> Result<()> {
    let writer = sodium::writer(&SEED)?;
    let leaves = [leaf(b"a")?, leaf(b"b")?];
    let hash = root(&leaves)?;
    let signature = sign_root(&hash, b"AB", &SEED)?;
    let mut signed = b"\x84\x6aSignature1\x47\xa2\x01\x32\x19\x01\x8b\x01\x42AB\x58\x20".to_vec();
    signed.extend(hash);
    sodium::verify(&writer, &signed, &signature)?;

    let mut expected =
        b"\xd2\x84\x47\xa2\x01\x32\x19\x01\x8b\x01\xa1\x19\x01\x8c\xa1\x20\x81".to_vec();
    expected.extend(b"\x58\x26\x83\x02\x00\x81\x58\x20");
    expected.extend(leaves[1]);
    expected.extend(b"\xf6\x58\x40");
    expected.extend(signature);
    assert_eq!(expected.len(), 124);
    assert_eq!(receipt(&leaves, 0, &signature)?, expected);
    verify_receipt(&leaves[0], 2, 0, b"AB", &writer, &expected)
}

#[test]
fn expected_leaf_position_size_context_and_writer_must_match() -> Result<()> {
    let writer = sodium::writer(&SEED)?;
    let other = sodium::writer(&[8; 32])?;
    let leaves = [leaf(b"a")?, leaf(b"b")?, leaf(b"c")?];
    let signature = sign_root(&root(&leaves)?, b"batch3", &SEED)?;
    let bytes = receipt(&leaves, 0, &signature)?;
    let check = |hash: &Hash, count, index, aad: &[u8], key: &[u8; 32]| {
        verify_receipt(hash, count, index, aad, key, &bytes)
    };
    check(&leaves[0], 3, 0, b"batch3", &writer)?;
    assert!(check(&leaves[1], 3, 0, b"batch3", &writer).is_err());
    assert!(check(&leaves[0], 3, 1, b"batch3", &writer).is_err());
    assert!(check(&leaves[0], 4, 0, b"batch3", &writer).is_err());
    assert!(check(&leaves[0], 3, 0, b"batch4", &writer).is_err());
    assert!(check(&leaves[0], 3, 0, b"batch3", &other).is_err());
    Ok(())
}

#[test]
fn malformed_or_altered_receipts_fail() -> Result<()> {
    let writer = sodium::writer(&SEED)?;
    let leaves = [leaf(b"a")?, leaf(b"b")?];
    let signature = sign_root(&root(&leaves)?, b"batch2", &SEED)?;
    let bytes = receipt(&leaves, 0, &signature)?;
    let check = |input: &[u8]| verify_receipt(&leaves[0], 2, 0, b"batch2", &writer, input);
    check(&bytes)?;
    for i in 0..bytes.len() {
        assert!(check(&bytes[..i]).is_err(), "accepted truncation at {i}");
        let mut altered = bytes.clone();
        altered[i] ^= 1;
        assert!(check(&altered).is_err(), "accepted change at {i}");
    }
    assert!(check(&[bytes.as_slice(), &[0]].concat()).is_err());

    // Keep the valid signature and sibling while changing the encoding of the proof.
    let with_proof = |proof: &[u8]| -> Result<Vec<u8>> {
        let wrapped = encode(|e| e.bytes(proof))?;
        Ok([SIGN1, PROTECTED, INCLUSION, &wrapped, DETACHED, &signature].concat())
    };
    let sibling = encode(|e| e.bytes(&leaves[1]))?;
    let nonminimal = [&[0x83, 0x18, 2, 0, 0x81][..], &sibling].concat();
    let extra = [&[0x83, 2, 0, 0x82][..], &sibling, &sibling].concat();
    let trailing = [&[0x83, 2, 0, 0x81][..], &sibling, &[0]].concat();
    for proof in [nonminimal, extra, trailing, vec![0x83, 2, 0, 0x80]] {
        assert_eq!(check(&with_proof(&proof)?), Err(INVALID));
    }
    Ok(())
}

#[test]
fn singleton_root_and_receipt_bounds() -> Result<()> {
    let writer = sodium::writer(&SEED)?;
    let hash = leaf(b"only")?;
    assert_eq!(root(&[]), Err(INVALID));
    assert_eq!(root(&[hash])?, hash);
    let signature = sign_root(&hash, b"batch1", &SEED)?;
    verify_root(&hash, b"batch1", &writer, &signature)?;
    assert_eq!(receipt(&[hash], 0, &signature), Err(UNSUPPORTED));
    assert_eq!(receipt(&[hash, hash], 2, &signature), Err(INVALID));
    let verify = |count| verify_receipt(&hash, count, 0, b"batch1", &writer, &[]);
    assert_eq!(verify(0), Err(INVALID));
    assert_eq!(verify(1), Err(UNSUPPORTED));
    assert_eq!(verify(MAX_LEAVES + 1), Err(UNSUPPORTED));
    Ok(())
}

#[test]
fn largest_receipt_without_materializing_the_whole_tree() -> Result<()> {
    let writer = sodium::writer(&SEED)?;
    let hash = leaf(b"last")?;
    let mut root = hash;
    // The final leaf in a complete tree has one left sibling at every level.
    let mut proof = b"\x83\x1a\x00\x02\x00\x00\x1a\x00\x01\xff\xff\x91".to_vec();
    for level in 0..17 {
        let left = [level; 32];
        proof.extend(b"\x58\x20");
        proof.extend(left);
        root = parent(&left, &root)?;
    }
    let aad = b"batch131072";
    let signature = sign_root(&root, aad, &SEED)?;
    let wrapped = encode(|e| e.bytes(&proof))?;
    let bytes = [SIGN1, PROTECTED, INCLUSION, &wrapped, DETACHED, &signature].concat();
    assert_eq!(bytes.len(), 677);
    verify_receipt(&hash, MAX_LEAVES, MAX_LEAVES - 1, aad, &writer, &bytes)
}
