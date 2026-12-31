use std::fmt;

use serde::{Serialize, Serializer, ser::SerializeStruct};

use crate::{encode::Encodable, hash_raw_transaction};

#[derive(Debug, Clone)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub lock_time: u32,
    pub is_segwit: bool,
}

impl Transaction {
    fn txid(&self) -> Txid {
        let mut writer = Vec::new();
        let _ = self.version.consensus_encode(&mut writer);
        let _ = self.inputs.consensus_encode(&mut writer);
        let _ = self.outputs.consensus_encode(&mut writer);
        let _ = self.lock_time.consensus_encode(&mut writer);
        hash_raw_transaction(&writer)
    }
}

/// Serialization format into JSON.
impl Serialize for Transaction {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut transaction = serializer.serialize_struct("transaction", 5)?;
        transaction.serialize_field("transaction_id", &self.txid())?;
        transaction.serialize_field("version", &self.version)?;
        transaction.serialize_field("inputs", &self.inputs)?;
        transaction.serialize_field("outputs", &self.outputs)?;
        transaction.serialize_field("lock_time", &self.lock_time)?;
        transaction.end()
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Txid(pub [u8; 32]);

impl fmt::Display for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl Serialize for Txid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut bytes = self.0.clone();
        bytes.reverse();
        serializer.serialize_str(&hex::encode(&bytes))
    }
}

impl Serialize for Input {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut input = serializer.serialize_struct("input", 5)?;
        input.serialize_field("txid", &self.txid)?;
        input.serialize_field("vout", &self.vout)?;
        input.serialize_field("script_sig", &hex::encode(&self.script_sig))?;
        if !self.witness.content.is_empty() {
            let s: Vec<String> = self
                .witness
                .content
                .iter()
                .map(|w| hex::encode(w))
                .collect();
            input.serialize_field("txinwitness", &s)?;
        }
        input.serialize_field("sequence", &self.sequence)?;
        input.end()
    }
}

impl Serialize for Output {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut input = serializer.serialize_struct("output", 2)?;
        input.serialize_field("amount", &self.amount.to_btc())?;
        input.serialize_field("script_pubkey", &hex::encode(&self.script_pubkey))?;
        input.end()
    }
}

trait BitcoinValue {
    fn to_btc(&self) -> f64;
}

#[derive(Debug, Serialize)]
pub struct CompactSize(pub u64);

#[derive(Debug, Serialize, Clone)]
pub struct Amount(pub u64);

impl BitcoinValue for Amount {
    fn to_btc(&self) -> f64 {
        (self.0 as f64) / 100_000_000.0
    }
}

fn as_btc<S: Serializer, T: BitcoinValue>(t: &T, s: S) -> Result<S::Ok, S::Error> {
    let btc = t.to_btc();
    s.serialize_f64(btc)
}

#[derive(Debug, Clone)]
pub struct Input {
    pub txid: Txid,
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Witness,
}

impl Input {
    pub fn to_utxo_key(&self) -> UtxoKey {
        UtxoKey(self.txid.clone(), self.vout)
    }
}

#[derive(Debug, Clone)]
pub struct Witness {
    pub content: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Output {
    // Can also serialize with:
    //#[serde(serialize_with = "as_btc")]
    pub amount: Amount,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct UtxoKey(pub Txid, pub u32);

impl fmt::Display for UtxoKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.0, self.1)
    }
}
