use std::fmt;

use serde::{Serialize, Serializer, ser::SerializeStruct};

#[derive(Debug, Serialize, Clone)]
pub struct Transaction {
    pub transaction_id: Txid,
    pub version: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub lock_time: u32,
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
        let mut input = serializer.serialize_struct("input", 4)?;
        input.serialize_field("txid", &self.txid)?;
        input.serialize_field("vout", &self.vout)?;
        input.serialize_field("script_sig", &hex::encode(&self.script_sig))?;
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
}

impl Input {
    pub fn to_utxo_key(&self) -> UtxoKey {
        UtxoKey(self.txid.clone(), self.vout)
    }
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
