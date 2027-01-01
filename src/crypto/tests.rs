use super::*;
use crate::testing::hex;

fn counting<const N: usize>(first: u8) -> Secret<N> {
    Secret::fill(|bytes| {
        for (byte, value) in bytes.iter_mut().zip(first..) {
            *byte = value;
        }
    })
}

#[test]
fn sha256_has_the_standard_answer_for_any_split() {
    // SAFETY: the function takes nothing.
    let size = unsafe { sodium::crypto_hash_sha256_statebytes() };
    assert_eq!(size, size_of::<sodium::Sha256>());
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for parts in [&[b"abc".as_slice()] as &[&[u8]], &[b"a", b"", b"bc"]] {
        assert_eq!(format!("{:?}", sha256(parts)), expected);
    }
}

#[test]
fn derive_matches_rfc_5869_without_salt_and_info() {
    assert_eq!(
        derive(&[0x0b; 22], b"").bytes().as_slice(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d")
    );
}

// The XChaCha20-Poly1305 example of draft-irtf-cfrg-xchacha-03.
#[test]
fn encryption_matches_the_published_example_and_every_change_is_refused() {
    let key = counting(0x80);
    let nonce = *counting::<NONCE>(0x40).bytes();
    let context = hex("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
        for the future, sunscreen would be it.";
    let cipher = encrypt(&key, &nonce, &context, plain);
    assert_eq!(
        cipher,
        hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa644\
            0bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e\
            3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7\
            987947deafd8780acf49"
        )
    );
    assert_eq!(
        decrypt(&key, &nonce, &context, &cipher).unwrap().bytes(),
        plain
    );

    let damaged = |result: Result<SecretBytes>| {
        assert_eq!(result.err(), Some(Error::Damaged(Place::Input)));
    };
    for at in 0..cipher.len() {
        let mut changed = cipher.clone();
        changed[at] ^= 1;
        damaged(decrypt(&key, &nonce, &context, &changed));
    }
    let mut other = nonce;
    other[NONCE - 1] ^= 1;
    damaged(decrypt(&key, &other, &context, &cipher));
    damaged(decrypt(&key, &nonce, &context[1..], &cipher));
    damaged(decrypt(&counting(0x81), &nonce, &context, &cipher));
    damaged(decrypt(&key, &nonce, &context, &cipher[..TAG - 1]));
}

// The expected key is from the separate Argon2id code of OpenSSL.
#[test]
fn argon2id_matches_another_implementation() {
    let input = Hash(*counting(0).bytes());
    let salt = *counting(0).bytes();
    let key = argon2id(&input, &salt, Cost::new(3, 65_536).unwrap()).unwrap();
    assert_eq!(
        key.bytes().as_slice(),
        hex("726e2920279543acc91de15d8c029166b9baef5ae5a9a2bbd2c485562b43555f")
    );
}

#[test]
fn a_cost_outside_the_limits_does_not_exist() {
    for (passes, memory) in [(3, 65_536), (16, 1_048_576)] {
        assert!(Cost::new(passes, memory).is_ok());
    }
    for (passes, memory) in [
        (2, 65_536),
        (17, 65_536),
        (3, 65_535),
        (3, 1_048_577),
        (u64::MAX, u64::MAX),
    ] {
        assert_eq!(Cost::new(passes, memory), Err(Error::InvalidInput));
    }
}

// Test 2 of RFC 8032.
#[test]
fn signing_matches_the_standard() {
    let seed = Key::from_slice(&hex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ))
    .unwrap();
    let (public, signature) = sign(&seed, &[0x72]);
    assert_eq!(
        public.as_slice(),
        hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    );
    assert_eq!(
        signature.as_slice(),
        hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
    );
}

#[test]
fn verification_accepts_exactly_what_the_format_accepts() {
    for (case, public, message, signature, valid) in [
        (
            "ordinary",
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "6578616d706c65",
            "8805145874501e0f04bc0eb2a1da51e1daa706d848cd0af4c2ba3c40ff258468bc541e4671a7c943\
            a795409cc5aaa77e86adaa440467dc072df41f4c1b61fc0e",
            true,
        ),
        (
            "first half with a small-order part",
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "6578616d706c65",
            "4c261951fba9f4ba7ece40431f212269f58becc2473c54cecda0e8f1e6f9d2537cad45286421b403\
            4216daa694e9f9dbedcda2d318909ebe3f9b72973d50dd0f",
            false,
        ),
        (
            "public key with a small-order part",
            "b154bd62188ae283dd187fefe8c31f5e276edf083b4cff11c9d5cff856c74440",
            "6578616d706c652034",
            "b31b20f50426242514d81b383548bd90de72fd0b8cf2382a88f9f52ce5076b23694264fe7521102e\
            17f1b54af241fbf0b3a3c98e9eec747bda1185c1d62c7703",
            true,
        ),
        (
            "changed message",
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "4578616d706c65",
            "8805145874501e0f04bc0eb2a1da51e1daa706d848cd0af4c2ba3c40ff258468bc541e4671a7c943\
            a795409cc5aaa77e86adaa440467dc072df41f4c1b61fc0e",
            false,
        ),
        (
            "second half not below the group order",
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "6578616d706c65",
            "8805145874501e0f04bc0eb2a1da51e1daa706d848cd0af4c2ba3c40ff258468a92814a38b0adc9b\
            7d32383fa4a4869386adaa440467dc072df41f4c1b61fc1e",
            false,
        ),
        (
            "small-order public key",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "6578616d706c65",
            "b31b20f50426242514d81b383548bd90de72fd0b8cf2382a88f9f52ce5076b23e878dca548664051\
            e5e695d8c157b538a506f9a3dd9f0e9cfed7f4de62238207",
            false,
        ),
        (
            "noncanonical public key",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "6578616d706c65",
            "b31b20f50426242514d81b383548bd90de72fd0b8cf2382a88f9f52ce5076b23e878dca548664051\
            e5e695d8c157b538a506f9a3dd9f0e9cfed7f4de62238207",
            false,
        ),
        (
            "small-order first half",
            "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
            "6578616d706c65",
            "010000000000000000000000000000000000000000000000000000000000000032424bdd90710b81\
            21266c12f33d163edbfd8927a1bd658f13a2f6d73504560f",
            false,
        ),
    ] {
        let public = hex(public).try_into().unwrap();
        let signature = hex(signature).try_into().unwrap();
        assert_eq!(verify(&public, &hex(message), &signature), valid, "{case}");
    }
}

#[test]
fn x_wing_matches_the_fixture_of_the_format() {
    let seed = counting(0);
    let public = opening_public(&seed);
    let mut ciphertext = [0; CIPHERTEXT];
    let shared = Key::fill(|shared| {
        // SAFETY: the lengths are those of `encapsulate`, and the input has 64 bytes.
        done(unsafe {
            sodium::crypto_kem_xwing_enc_deterministic(
                ciphertext.as_mut_ptr(),
                shared.as_mut_ptr(),
                public.as_ptr(),
                counting::<64>(0).bytes().as_ptr(),
            )
        });
    });
    for (bytes, expected) in [
        (
            public.as_slice(),
            "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b",
        ),
        (
            &ciphertext,
            "351ec305905fa2cd88554c7e1d6a61b8f3c6fdbfdc5ac27568a4c9499e137124",
        ),
        (
            shared.bytes(),
            "2346ac22902583e940637aae3e669a9f754a63fe7cf2c2b39c1c52c21f94de28",
        ),
    ] {
        assert_eq!(format!("{:?}", sha256(&[bytes])), expected);
    }
    let (opened, derived) = decapsulate(&seed, &ciphertext).unwrap();
    assert_eq!(opened.bytes(), shared.bytes());
    assert_eq!(derived, public);
}

#[test]
fn a_key_of_zeros_is_not_a_public_key() {
    assert!(encapsulate(&[0; OPENING_PUBLIC]).is_err());
}
