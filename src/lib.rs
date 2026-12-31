use sha2::{Digest, Sha256};
use std::error::Error;
use std::io::{Error as IoError, Read};
use transaction::{Amount, CompactSize, Input, Output, Transaction, Txid, Witness};

mod encode;
mod interpreter;
mod transaction;
mod verifier;

fn read_compact_size(bytes_slice: &mut &[u8]) -> Result<CompactSize, IoError> {
    let mut buffer = [0; 1];
    bytes_slice.read(&mut buffer)?;
    match buffer[0] {
        0..=252 => Ok(CompactSize(buffer[0] as u64)),
        253 => {
            let mut buffer = [0; 2];
            bytes_slice.read(&mut buffer)?;
            Ok(CompactSize(u16::from_le_bytes(buffer) as u64))
        }
        254 => {
            let mut buffer = [0; 4];
            bytes_slice.read(&mut buffer)?;
            Ok(CompactSize(u32::from_le_bytes(buffer) as u64))
        }
        255 => {
            let mut buffer = [0; 8];
            bytes_slice.read(&mut buffer)?;
            Ok(CompactSize(u64::from_le_bytes(buffer)))
        }
    }
}

fn read_u32(bytes_slice: &mut &[u8]) -> Result<u32, IoError> {
    let mut buffer = [0; 4];
    // let version_bytes = <[u8; 4]>::try_from(&tx_bytes[0..4]).unwrap();
    bytes_slice.read(&mut buffer)?;
    Ok(u32::from_le_bytes(buffer))
}

fn read_u8(bytes_slice: &mut &[u8]) -> Result<u8, IoError> {
    let mut buffer = [0; 1];
    bytes_slice.read(&mut buffer)?;
    Ok(u8::from_le_bytes(buffer))
}

fn read_u64(bytes_slice: &mut &[u8]) -> Result<u64, IoError> {
    let mut buffer = [0; 8];
    bytes_slice.read(&mut buffer)?;
    Ok(u64::from_le_bytes(buffer))
}

fn read_txid(bytes_slice: &mut &[u8]) -> Result<Txid, IoError> {
    let mut buffer = [0; 32];
    bytes_slice.read(&mut buffer)?;
    Ok(Txid(buffer))
}

fn read_script(bytes_slice: &mut &[u8]) -> Result<Vec<u8>, IoError> {
    let script_size = read_compact_size(bytes_slice)?.0 as usize;
    let mut buffer = vec![0_u8; script_size];
    bytes_slice.read(&mut buffer)?;
    Ok(buffer)
}

pub(crate) fn hash_raw_transaction(transaction_bytes: &[u8]) -> Txid {
    let mut hasher = Sha256::new();
    hasher.update(transaction_bytes);
    let hash = hasher.finalize();

    let mut hasher2 = Sha256::new();
    hasher2.update(hash);
    let hash2 = hasher2.finalize();

    Txid(hash2.into())
}

pub fn decode_to_tx(tx_hex: &str) -> Result<Transaction, Box<dyn Error>> {
    let tx_bytes = hex::decode(tx_hex).map_err(|e| format!("Hex decode error: {}", e))?;
    let mut bytes_slice = tx_bytes.as_slice();
    let version = read_u32(&mut bytes_slice)?;

    let input_count = read_compact_size(&mut bytes_slice)?.0;

    if input_count == 0 {
        // Transaction is segwit based on the marker field.
        let flag = read_u8(&mut bytes_slice)?;

        if flag != 0x01 {
            // Return error
            panic!("Unsupported flag {}", flag)
        }

        let input_count = read_compact_size(&mut bytes_slice)?.0;
        let mut inputs: Vec<Input> = vec![];
        for i in 0..input_count {
            inputs.push(Input {
                txid: read_txid(&mut bytes_slice)?,
                vout: read_u32(&mut bytes_slice)?,
                script_sig: read_script(&mut bytes_slice)?,
                sequence: read_u32(&mut bytes_slice)?,
                witness: Witness { content: vec![] },
            });
        }

        let output_count = read_compact_size(&mut bytes_slice)?.0;
        let mut outputs: Vec<Output> = vec![];
        for i in 0..output_count {
            outputs.push(Output {
                amount: Amount(read_u64(&mut bytes_slice)?),
                script_pubkey: read_script(&mut bytes_slice)?,
            });
        }

        for i in 0..input_count {
            let input = inputs.get_mut(i as usize).unwrap();
            let stack_items_count = read_compact_size(&mut bytes_slice)?.0;
            for s in 0..stack_items_count {
                let script = read_script(&mut bytes_slice)?;
                input.witness.content.push(script);
            }
        }

        let lock_time = read_u32(&mut bytes_slice)?;
        let tx = Transaction {
            version: version,
            inputs: inputs,
            outputs: outputs,
            lock_time: lock_time,
            is_segwit: true,
        };
        return Ok(tx);
    }

    let mut inputs: Vec<Input> = vec![];
    for i in 0..input_count {
        inputs.push(Input {
            txid: read_txid(&mut bytes_slice)?,
            vout: read_u32(&mut bytes_slice)?,
            script_sig: read_script(&mut bytes_slice)?,
            sequence: read_u32(&mut bytes_slice)?,
            witness: Witness { content: vec![] },
        });
    }

    let output_count = read_compact_size(&mut bytes_slice)?.0;
    let mut outputs: Vec<Output> = vec![];
    for i in 0..output_count {
        outputs.push(Output {
            amount: Amount(read_u64(&mut bytes_slice)?),
            script_pubkey: read_script(&mut bytes_slice)?,
        });
    }

    let lock_time = read_u32(&mut bytes_slice)?;

    Ok(Transaction {
        version: version,
        inputs: inputs,
        outputs: outputs,
        lock_time: lock_time,
        is_segwit: false,
    })
}

pub fn decode_to_json(tx_hex: &str) -> Result<String, Box<dyn Error>> {
    let tx = decode_to_tx(tx_hex)?;
    Ok(serde_json::to_string_pretty(&tx)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_input_count() -> Result<(), IoError> {
        let bytes = [252_u8];
        assert_eq!(252, read_compact_size(&mut bytes.as_slice())?.0);

        let bytes = [253_u8, 0_u8, 1_u8];
        assert_eq!(256, read_compact_size(&mut bytes.as_slice())?.0);

        let bytes = [253_u8, 1_u8, 1_u8];
        assert_eq!(257, read_compact_size(&mut bytes.as_slice())?.0);

        let bytes = [254_u8, 0_u8, 0_u8, 0_u8, 1_u8];
        assert_eq!(256_u64.pow(3), read_compact_size(&mut bytes.as_slice())?.0);

        let bytes = [255_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 1_u8];
        assert_eq!(256_u64.pow(7), read_compact_size(&mut bytes.as_slice())?.0);

        Ok(())
    }
}
