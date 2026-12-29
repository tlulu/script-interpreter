use std::{
    collections::HashMap,
    error::Error,
    io::{self, Write},
};

use k256::ecdsa::VerifyingKey;
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256};

use crate::{
    encode::Encodable,
    transaction::{Output, Transaction, UtxoKey},
};

#[derive(Clone)]
pub struct TransactionContext {
    pub tx: Transaction,
    pub prev_outputs: HashMap<UtxoKey, Output>,
}

pub struct SignatureVerifier {}
struct Signature {
    der_signature: Vec<u8>,
    sighash: [u8; 1],
}

#[derive(thiserror::Error, Debug, PartialEq)]
pub enum VerifierError {
    #[error("missing transaction context for utxo_key: {0}")]
    MissingContext(String),
}

impl SignatureVerifier {
    /// Verifies that the signature of a transaction is valid.
    /// The signature format is <DER> <SIGHASH>.
    /// Follows the steps here: https://en.bitcoin.it/wiki/OP_CHECKSIG
    pub fn verify(
        context: &TransactionContext,
        sig_bytes: &Vec<u8>,
        pubkey_bytes: &Vec<u8>,
    ) -> Result<bool, Box<dyn Error>> {
        let Some(input) = context
            .tx
            .inputs
            .iter()
            .find(|i| i.script_sig[1..] == *sig_bytes)
        // Input script_sig still includes the OP_PUSHBYTES so we need to exclude it.
        else {
            return Ok(false);
        };

        let sig_der: Vec<u8> = sig_bytes[0..sig_bytes.len() - 1].to_vec();
        let sig_hash_byte: [u8; 1] = [sig_bytes[sig_bytes.len() - 1]];
        // TODO handle different sighash types.

        let tx = Self::build_txn_for_signature(context, &input.to_utxo_key())?;
        let msg_hash = Self::create_msg_hash(&tx, &sig_hash_byte)?;

        let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(pubkey_bytes) else {
            return Ok(false);
        };

        let Ok(signature) = k256::ecdsa::Signature::from_der(&sig_der) else {
            return Ok(false);
        };

        Ok(verifying_key.verify_prehash(&msg_hash, &signature).is_ok())
    }

    /// Hashes a transaction for signing. Signing this will produce the signature in the script_sig
    ///
    /// # Arguments
    /// * `tx` - the transaction to be hashed
    /// * `sighash_byte` - a byte representing the hash type. Hash types described here: https://en.bitcoin.it/wiki/OP_CHECKSIG. This will be appended to the end of the modified transaction.
    ///
    fn create_msg_hash(tx: &Transaction, sighash_byte: &[u8; 1]) -> Result<Vec<u8>, io::Error> {
        let mut buffer = vec![];
        tx.consensus_encode(&mut buffer)?;
        let sig_hash = (sighash_byte[0] as u32).to_le_bytes();
        // Append the sighash_type at the end.
        let _ = buffer.write_all(&sig_hash);

        // Double SHA256
        let mut hasher = Sha256::new();
        hasher.update(buffer);
        let hash = hasher.finalize();

        let mut hasher2 = Sha256::new();
        hasher2.update(hash);
        let hash2 = hasher2.finalize();

        Ok(hash2.to_vec())
    }

    ///  Returns a modified transaction to be signed.
    ///
    /// # Arguments
    /// * `target_input` - the utxo that will be spent
    fn build_txn_for_signature(
        context: &TransactionContext,
        target_input: &UtxoKey,
    ) -> Result<Transaction, VerifierError> {
        let version = context.tx.version;
        let mut inputs = context.tx.inputs.clone();
        let outputs = context.tx.outputs.clone();
        let lock_time = context.tx.lock_time;
        let transaction_id = context.tx.transaction_id.clone();

        // Set the script_sig fields to the output's script_pubkey.
        for input in inputs.iter_mut() {
            let utxo_key = input.to_utxo_key();
            if utxo_key == *target_input {
                let Some(output) = context.prev_outputs.get(&utxo_key) else {
                    return Err(VerifierError::MissingContext(utxo_key.to_string()));
                };
                input.script_sig = output.script_pubkey.clone();
            } else {
                input.script_sig = "".as_bytes().to_vec();
            }
        }

        Ok(Transaction {
            transaction_id,
            version,
            inputs,
            outputs,
            lock_time,
        })
    }
}

#[cfg(test)]
mod test {
    use crate::decode_to_tx;

    use super::*;

    #[test]
    fn test_verify() {
        // https://mempool.space/tx/f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
        let tx_hex = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        // https://mempool.space/tx/0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9
        let prev_tx_hex = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0134ffffffff0100f2052a0100000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        let tx = decode_to_tx(&tx_hex).unwrap();
        let prev_tx = decode_to_tx(&prev_tx_hex).unwrap();
        let mut map = HashMap::new();
        map.insert(tx.inputs[0].to_utxo_key(), prev_tx.outputs[0].clone());

        let signature = tx.inputs[0].script_sig.clone();
        let context = TransactionContext {
            tx: tx,
            prev_outputs: map,
        };
        let pubkey = "0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3";
        let pubkey_bytes = hex::decode(pubkey).unwrap();
        let result =
            SignatureVerifier::verify(&context, &signature[1..].to_vec(), &pubkey_bytes).unwrap();
        assert_eq!(result, true);
    }
}
