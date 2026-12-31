//! Record tickets carry a single digest. File tickets carry a bounded list.
use super::{Descriptor, Ed25519Proof, ObjectKind, PARTS, Proof, Ticket};
use crate::scoped::envelope::{Bytes, Id};
use keypaste_cbor::{Decoder, Encoder, Result as Encoded};
use vault_base::{INVALID, Result, UNSUPPORTED, crypto};

fn bytes<const N: usize>(d: &mut Decoder<'_>) -> Result<Bytes<N>> {
    Ok(Bytes(
        d.bytes()
            .map_err(|_| INVALID)?
            .try_into()
            .map_err(|_| INVALID)?,
    ))
}

impl Ticket {
    // An in-memory equality check for shared attachments. This digest is never persisted.
    pub(in crate::scoped) fn file_fingerprint(&self) -> Result<[u8; 32]> {
        // File tickets have under 256 fixed bytes and at most 64 CBOR digests.
        let mut bytes = [0; 256 + 34 * PARTS];
        let mut e = Encoder::new(&mut bytes);
        self.encode_file(&mut e).map_err(|_| INVALID)?;
        let len = e.finish().map_err(|_| INVALID)?;
        crypto::sha256(&bytes[..len])
    }

    pub(in crate::scoped) fn encode_index(
        &self,
        e: &mut Encoder<'_>,
        writer_index: Option<usize>,
    ) -> Encoded<()> {
        self.encode_ticket(e, ObjectKind::Record, writer_index)
    }

    pub(in crate::scoped) fn encode_file(&self, e: &mut Encoder<'_>) -> Encoded<()> {
        self.encode_ticket(e, ObjectKind::File, None)
    }

    fn encode_ticket(
        &self,
        e: &mut Encoder<'_>,
        kind: ObjectKind,
        writer_index: Option<usize>,
    ) -> Encoded<()> {
        if self.kind() != kind {
            return Err(keypaste_cbor::Error::UnexpectedType);
        }
        let Proof::Ed25519(proof) = &self.proof;
        e.array(8)?;
        e.bytes(self.id().bytes())?;
        e.bytes(self.version().bytes())?;
        e.uint(self.length() as u64)?;
        match kind {
            ObjectKind::Record => {
                let [part] = self.parts() else {
                    return Err(keypaste_cbor::Error::UnexpectedType);
                };
                e.bytes(&part.0)?;
            }
            ObjectKind::File => {
                e.array(self.parts().len())?;
                for part in self.parts() {
                    e.bytes(&part.0)?;
                }
            }
        }
        e.bytes(&self.wrapped.0)?;
        e.uint(1)?;
        if let Some(index) = writer_index {
            e.uint(index as u64)?;
        } else {
            e.bytes(&proof.writer.0)?;
        }
        e.bytes(&proof.signature.0)
    }

    pub(in crate::scoped) fn decode_index(
        d: &mut Decoder<'_>,
        read_writer: impl FnOnce(&mut Decoder<'_>) -> Result<Bytes<32>>,
    ) -> Result<Self> {
        Self::decode_ticket(d, ObjectKind::Record, read_writer)
    }

    pub(in crate::scoped) fn decode_file(d: &mut Decoder<'_>) -> Result<Self> {
        Self::decode_ticket(d, ObjectKind::File, bytes)
    }

    fn decode_ticket(
        d: &mut Decoder<'_>,
        kind: ObjectKind,
        read_writer: impl FnOnce(&mut Decoder<'_>) -> Result<Bytes<32>>,
    ) -> Result<Self> {
        if d.array() != Ok(8) {
            return Err(INVALID);
        }
        let descriptor = Descriptor {
            kind,
            id: Id::from_bytes(bytes(d)?.0)?,
            version: Id::from_bytes(bytes(d)?.0)?,
            length: usize::try_from(d.uint().map_err(|_| INVALID)?).map_err(|_| UNSUPPORTED)?,
            parts: match kind {
                ObjectKind::Record => vec![bytes(d)?],
                ObjectKind::File => {
                    let count = d.array().map_err(|_| INVALID)?;
                    if !(1..=PARTS).contains(&count) {
                        return Err(INVALID);
                    }
                    (0..count).map(|_| bytes(d)).collect::<Result<_>>()?
                }
            },
        };
        let wrapped = bytes(d)?;
        if d.uint().map_err(|_| INVALID)? != 1 {
            return Err(UNSUPPORTED);
        }
        let proof = Proof::Ed25519(Ed25519Proof {
            writer: read_writer(d)?,
            signature: bytes(d)?,
        });
        let ticket = Self {
            descriptor,
            wrapped,
            proof,
        };
        ticket.check()?;
        Ok(ticket)
    }
}
