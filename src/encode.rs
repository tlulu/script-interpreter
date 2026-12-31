use std::io::{self, Error, Write};

use crate::transaction::{CompactSize, Input, Output, Transaction};

// Copied from https://docs.rs/bitcoin/latest/src/bitcoin/consensus/encode.rs.html#321
pub trait Encodable {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error>;
}

/// Serializes a transaction into binary.
impl Encodable for Transaction {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += self.version.consensus_encode(writer)?;
        if self.is_segwit {
            len += (0x00 as u8).consensus_encode(writer)?;
            len += (0x01 as u8).consensus_encode(writer)?;
        }
        len += self.inputs.consensus_encode(writer)?;
        len += self.outputs.consensus_encode(writer)?;
        if self.is_segwit {
            // Witness field
            for input in self.inputs.iter() {
                len += CompactSize(input.witness.content.len() as u64).consensus_encode(writer)?;
                for witness in input.witness.content.clone() {
                    len += CompactSize(witness.len() as u64).consensus_encode(writer)?;
                    len += witness.consensus_encode(writer)?;
                }
            }
        }
        len += self.lock_time.consensus_encode(writer)?;
        Ok(len)
    }
}

impl Encodable for CompactSize {
    // Compact size rules: https://learnmeabitcoin.com/technical/general/compact-size/
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        match self.0 {
            0..=252 => {
                (self.0 as u8).consensus_encode(writer)?;
                Ok(1)
            }
            253..=65535 => {
                253_u8.consensus_encode(writer)?;
                (self.0 as u16).consensus_encode(writer)?;
                Ok(3)
            }
            65536..=4294967295 => {
                254_u8.consensus_encode(writer)?;
                (self.0 as u32).consensus_encode(writer)?;
                Ok(5)
            }
            _ => {
                255_u8.consensus_encode(writer)?;
                (self.0 as u64).consensus_encode(writer)?;
                Ok(9)
            }
        }
    }
}

impl Encodable for Vec<Input> {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += CompactSize(self.len() as u64).consensus_encode(writer)?;
        for input in self {
            len += input.consensus_encode(writer)?;
        }
        Ok(len)
    }
}

impl Encodable for Input {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += self.txid.0.consensus_encode(writer)?;
        len += self.vout.consensus_encode(writer)?;
        len += CompactSize(self.script_sig.len() as u64).consensus_encode(writer)?;
        len += self.script_sig.consensus_encode(writer)?;
        len += self.sequence.consensus_encode(writer)?;
        Ok(len)
    }
}

impl Encodable for Vec<Output> {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += CompactSize(self.len() as u64).consensus_encode(writer)?;
        for output in self {
            len += output.consensus_encode(writer)?;
        }
        Ok(len)
    }
}

impl Encodable for Output {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += self.amount.0.consensus_encode(writer)?;
        len += CompactSize(self.script_pubkey.len() as u64).consensus_encode(writer)?;
        len += self.script_pubkey.consensus_encode(writer)?;
        Ok(len)
    }
}

impl Encodable for u8 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let buffer = u8::to_le_bytes(*self);
        let len = writer.write(buffer.as_slice())?;
        Ok(len)
    }
}

impl Encodable for u16 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let buffer = u16::to_le_bytes(*self);
        let len = writer.write(buffer.as_slice())?;
        Ok(len)
    }
}

impl Encodable for u32 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, Error> {
        let buffer = u32::to_le_bytes(*self);
        let len = writer.write(buffer.as_slice())?;
        Ok(len)
    }
}

impl Encodable for u64 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, Error> {
        let buffer = u64::to_le_bytes(*self);
        let len = writer.write(buffer.as_slice())?;
        Ok(len)
    }
}

impl Encodable for usize {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, Error> {
        let buffer = usize::to_le_bytes(*self);
        let len = writer.write(buffer.as_slice())?;
        Ok(len)
    }
}

impl Encodable for [u8; 32] {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let len = writer.write(self.as_slice())?;
        Ok(len)
    }
}

impl Encodable for Vec<u8> {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, io::Error> {
        let len = writer.write(self.as_slice())?;
        Ok(len)
    }
}

impl Encodable for String {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, Error> {
        let len = writer.write(self.as_bytes())?;
        Ok(len)
    }
}

#[cfg(test)]
mod test {
    use crate::decode_tx;

    use super::*;

    #[test]
    fn encode_legacy_transaction() {
        let mut buffer = vec![];
        let tx_hex = "010000000242d5c1d6f7308bbe95c0f6e1301dd73a8da77d2155b0773bc297ac47f9cd7380010000006a4730440220771361aae55e84496b9e7b06e0a53dd122a1425f85840af7a52b20fa329816070220221dd92132e82ef9c133cb1a106b64893892a11acf2cfa1adb7698dcdc02f01b0121030077be25dc482e7f4abad60115416881fe4ef98af33c924cd8b20ca4e57e8bd5feffffff75c87cc5f3150eefc1c04c0246e7e0b370e64b17d6226c44b333a6f4ca14b49c000000006b483045022100e0d85fece671d367c8d442a96230954cdda4b9cf95e9edc763616d05d93e944302202330d520408d909575c5f6976cc405b3042673b601f4f2140b2e4d447e671c47012103c43afccd37aae7107f5a43f5b7b223d034e7583b77c8cd1084d86895a7341abffeffffff02ebb10f00000000001976a9144ef88a0b04e3ad6d1888da4be260d6735e0d308488ac508c1e000000000017a91476c0c8f2fc403c5edaea365f6a284317b9cdf7258700000000";
        let tx = decode_tx(&tx_hex).unwrap();
        tx.consensus_encode(&mut buffer).unwrap();
        assert_eq!(buffer, hex::decode(&tx_hex).unwrap());
    }

    #[test]
    fn encode_segwit_transaction() {
        let mut buffer = vec![];
        let tx_hex = "02000000000101d2467ec855e99689ec0ac5978708c30cf4206e49e30dd81a2377c411cce40f0c0100000000feffffff028f0b1f00000000001600146f048d1381aa546a3e89e87f7549efc45f150b7fa9ce0f0000000000160014d850c02b89821f0f189ca7e81756c102241f7f4002473044022036c03ad8796f865c9348403fb705d5b984a4ef9565e8b0c81a1069f0f36bbeeb022034e9d5679e9783a441586fae034c78c60854ed71b7b53e6ef169e4f58153356101210355dd8af3cbfe5c3d3424b441069455a59ce0c8d5fe628da0913dae55037ef928bff62400";
        let tx = decode_tx(&tx_hex).unwrap();
        tx.consensus_encode(&mut buffer).unwrap();
        assert_eq!(buffer, hex::decode(&tx_hex).unwrap());
    }
}
