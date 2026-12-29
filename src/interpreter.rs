use std::error::Error;
use std::io::Read;

use OpCode::*;
use ScriptError::*;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::verifier::{SignatureVerifier, TransactionContext};

const ZERO_BYTES: Vec<u8> = vec![];

#[derive(Debug, PartialEq, Clone)]
enum Token {
    OpCode(OpCode),
    Input(Vec<u8>),
}

#[derive(thiserror::Error, Debug, PartialEq)]
pub enum ScriptError {
    #[error("invalid opcode byte: {0:#04x}")]
    BadOpcode(u8),

    #[error("invalid script: {0:?} {1}")]
    InvalidScript(OpCode, String),

    #[error("script failure: {0:?} {1}")]
    RunFailure(OpCode, String),

    #[error("script failure: {0:?} {1}")]
    InvalidSignature(OpCode, String),
}

#[allow(nonstandard_style)]
#[derive(Debug, PartialEq, Clone)]
enum OpCode {
    OP_0,
    OP_1,
    OP_2,
    OP_3,
    OP_PUSHBYTES_1,
    OP_PUSHBYTES_2,
    OP_PUSHBYTES_20,
    OP_PUSHBYTES_33,
    OP_PUSHBYTES_65,
    OP_PUSHBYTES_71,
    OP_IF,
    OP_ELSE,
    OP_ENDIF,
    OP_VERIFY,
    OP_ADD,
    OP_DUP,
    OP_HASH160,
    OP_EQUALVERIFY,
    OP_EQUAL,
    OP_CHECKSIG,
}

const CONDITIONAL_CODES: [OpCode; 3] = [OP_IF, OP_ELSE, OP_ENDIF];

struct ScriptInterpreter {
    stack: Vec<Vec<u8>>,
    condition_stack: Vec<bool>,
    context: Option<TransactionContext>,
}

impl ScriptInterpreter {
    fn new() -> Self {
        ScriptInterpreter {
            stack: Vec::new(),
            condition_stack: Vec::new(),
            context: None,
        }
    }

    fn with_context(context: TransactionContext) -> Self {
        ScriptInterpreter {
            stack: Vec::new(),
            condition_stack: Vec::new(),
            context: Some(context),
        }
    }

    fn execute_script(&mut self, tokens: &Vec<Token>) -> Result<Vec<u8>, Box<dyn Error>> {
        for token in tokens {
            match token {
                Token::OpCode(op_code) => {
                    self.execute_code(op_code)?;
                }
                Token::Input(bytes) => {
                    self.stack.push(bytes.to_vec());
                }
            }
        }

        Ok(self.stack.last().unwrap_or(&vec![]).to_vec())
    }

    // Full opcodes: https://opcodeexplained.com/opcodes/
    fn execute_code(&mut self, op_code: &OpCode) -> Result<(), Box<dyn Error>> {
        // Need to check if no parent is false to proceed with execution.
        if !CONDITIONAL_CODES.contains(op_code) && self.condition_stack.iter().any(|x| *x == false)
        {
            return Ok(());
        }
        match op_code {
            OP_0 => self.stack.push(vec![]),
            OP_1 => self.stack.push(u64::to_le_bytes(1).to_vec()),
            OP_2 => self.stack.push(u64::to_le_bytes(2).to_vec()),
            OP_3 => self.stack.push(u64::to_le_bytes(3).to_vec()),
            OP_PUSHBYTES_1 | OP_PUSHBYTES_2 | OP_PUSHBYTES_20 | OP_PUSHBYTES_33
            | OP_PUSHBYTES_65 | OP_PUSHBYTES_71 => {}
            OP_IF => {
                if self.stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                let top = self.stack.pop().unwrap();
                if top == ZERO_BYTES {
                    // Skip instructions until OP_ELSE or OP_ENDIF
                    self.condition_stack.push(false);
                } else {
                    // Otherwise execute until OP_ELSE or OP_ENDIF
                    self.condition_stack.push(true);
                }
            }
            OP_ELSE => {
                if self.condition_stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                let top = self.condition_stack.pop().unwrap();
                self.condition_stack.push(!top); // Flip the top
            }
            OP_ENDIF => {
                if self.condition_stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                self.condition_stack.pop();
            }
            OP_EQUALVERIFY => {
                if self.stack.len() < 2 {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack size less than 2".to_string(),
                    )));
                }
                let a = self.stack.pop().unwrap();
                let b = self.stack.pop().unwrap();
                if a != b {
                    return Err(Box::new(RunFailure(op_code.clone(), "".to_string())));
                }
            }
            OP_CHECKSIG => {
                if self.stack.len() < 2 {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack size less than 2".to_string(),
                    )));
                }
                let pubkey = self.stack.pop().unwrap();
                let signature = self.stack.pop().unwrap();
                let context = self.context.as_ref().ok_or_else(|| {
                    InvalidScript(
                        op_code.clone(),
                        "transaction context is missing".to_string(),
                    )
                })?;
                let result = SignatureVerifier::verify(&context, &signature, &pubkey)?;
                self.stack.push(u64::to_le_bytes(result as u64).to_vec());
            }
            OP_VERIFY => {
                if self.stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                let a = self.stack.pop().unwrap();
                let empty_string_bytes = hex::decode("").unwrap();
                if a == empty_string_bytes || a == ZERO_BYTES {
                    return Err(Box::new(RunFailure(op_code.clone(), "".to_string())));
                }
            }
            OP_ADD => {
                if self.stack.len() < 2 {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack size less than 2".to_string(),
                    )));
                }
                let a = u64::from_le_bytes(self.stack.pop().unwrap().try_into().unwrap());
                let b = u64::from_le_bytes(self.stack.pop().unwrap().try_into().unwrap());
                let sum = a + b;
                self.stack.push(sum.to_le_bytes().to_vec());
            }
            OP_DUP => {
                if self.stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                self.stack.push(self.stack.last().unwrap().clone());
            }
            OP_HASH160 => {
                if self.stack.is_empty() {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack is empty".to_string(),
                    )));
                }
                let bytes = self.stack.pop().unwrap();
                let sha256_hash = Sha256::digest(bytes);
                let ripemd160_hash = Ripemd160::digest(sha256_hash);
                self.stack.push(ripemd160_hash.to_vec());
            }
            OP_EQUAL => {
                if self.stack.len() < 2 {
                    return Err(Box::new(InvalidScript(
                        op_code.clone(),
                        "stack size less than 2".to_string(),
                    )));
                }
                let a = self.stack.pop().unwrap();
                let b = self.stack.pop().unwrap();
                if a == b {
                    self.stack.push(u64::to_le_bytes(1).to_vec());
                } else {
                    self.stack.push(u64::to_le_bytes(0).to_vec());
                }
            }
        }

        Ok(())
    }
}

fn tokenize(byte_slice: &mut &[u8], len: usize) -> Result<Vec<Token>, Box<dyn Error>> {
    let mut i = 0;
    let mut result: Vec<Token> = vec![];
    while i < len {
        let mut buffer = [0_u8; 1];
        byte_slice.read_exact(&mut buffer)?;
        let instr = buffer[0];

        if (0x01..=0x4b).contains(&instr) {
            let code = decode_opcode(instr)?;
            result.push(Token::OpCode(code));

            let mut push_bytes = vec![0_u8; instr as usize];
            byte_slice.read_exact(&mut push_bytes)?;
            result.push(Token::Input(push_bytes));
            i += instr as usize + 1;
        } else {
            let code = decode_opcode(instr)?;
            result.push(Token::OpCode(code));
            i += 1;
        }
    }

    Ok(result)
}

fn decode_opcode(byte: u8) -> Result<OpCode, ScriptError> {
    match byte {
        0x00 => Ok(OP_0),
        0x51 => Ok(OP_1),
        0x52 => Ok(OP_2),
        0x53 => Ok(OP_3),
        0x01 => Ok(OP_PUSHBYTES_1),
        0x02 => Ok(OP_PUSHBYTES_2),
        0x14 => Ok(OP_PUSHBYTES_20),
        0x21 => Ok(OP_PUSHBYTES_33),
        0x41 => Ok(OP_PUSHBYTES_65),
        0x47 => Ok(OP_PUSHBYTES_71),
        0x63 => Ok(OP_IF),
        0x67 => Ok(OP_ELSE),
        0x68 => Ok(OP_ENDIF),
        0x69 => Ok(OP_VERIFY),
        0x93 => Ok(OP_ADD),
        0x76 => Ok(OP_DUP),
        0xa9 => Ok(OP_HASH160),
        0x88 => Ok(OP_EQUALVERIFY),
        0xac => Ok(OP_CHECKSIG),
        0x87 => Ok(OP_EQUAL),
        _ => Err(ScriptError::BadOpcode(byte)),
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashMap;

    use crate::decode_to_tx;

    use super::*;

    #[test]
    fn test_decode_opcode() {
        assert_eq!(decode_opcode(0x76).unwrap(), OP_DUP);
    }

    #[test]
    fn test_bad_opcode() {
        assert_eq!(
            decode_opcode(0x99).unwrap_err(),
            ScriptError::BadOpcode(0x99)
        );
    }

    #[test]
    fn test_tokenize() {
        let script_pubkey_hex = "76a9144ef88a0b04e3ad6d1888da4be260d6735e0d308488ac";
        let bytes = hex::decode(script_pubkey_hex).unwrap();
        let mut bytes_slice = bytes.as_slice();
        let tokens = tokenize(&mut bytes_slice, bytes.len());
        let expected_tokens = vec![
            Token::OpCode(OP_DUP),
            Token::OpCode(OP_HASH160),
            Token::OpCode(OP_PUSHBYTES_20),
            Token::Input(hex::decode("4ef88a0b04e3ad6d1888da4be260d6735e0d3084").unwrap()),
            Token::OpCode(OP_EQUALVERIFY),
            Token::OpCode(OP_CHECKSIG),
        ];
        assert_eq!(tokens.unwrap(), expected_tokens)
    }

    #[test]
    fn test_invalid_script() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![Token::OpCode(OP_1), Token::OpCode(OP_ADD)];
        let result = script_vm.execute_script(&instr);
        assert_eq!(
            result.unwrap_err().downcast_ref::<ScriptError>().unwrap(),
            &ScriptError::InvalidScript(OP_ADD, "stack size less than 2".to_string())
        );
    }

    #[test]
    fn test_op_add() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_2),
            Token::OpCode(OP_ADD),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(3).to_vec());
    }

    #[test]
    fn test_op_dup() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_2),
            Token::OpCode(OP_DUP),
            Token::OpCode(OP_ADD),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(4).to_vec());
    }

    #[test]
    fn test_op_equal() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_2),
            Token::OpCode(OP_EQUAL),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(0).to_vec());

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_1),
            Token::OpCode(OP_EQUAL),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(1).to_vec());
    }

    #[test]
    fn test_op_equalverify() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_1),
            Token::OpCode(OP_EQUALVERIFY),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap().is_empty(), true);

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_2),
            Token::OpCode(OP_EQUALVERIFY),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(
            result.unwrap_err().downcast_ref::<ScriptError>().unwrap(),
            &ScriptError::RunFailure(OP_EQUALVERIFY, "".to_string())
        );
    }

    #[test]
    fn test_op_verify() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![Token::OpCode(OP_1), Token::OpCode(OP_VERIFY)];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap().is_empty(), true);

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_PUSHBYTES_1),
            Token::Input(hex::decode("").unwrap()),
            Token::OpCode(OP_VERIFY),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(
            result.unwrap_err().downcast_ref::<ScriptError>().unwrap(),
            &ScriptError::RunFailure(OP_VERIFY, "".to_string())
        );

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![Token::OpCode(OP_0), Token::OpCode(OP_VERIFY)];
        let result = script_vm.execute_script(&instr);
        assert_eq!(
            result.unwrap_err().downcast_ref::<ScriptError>().unwrap(),
            &ScriptError::RunFailure(OP_VERIFY, "".to_string())
        );
    }

    #[test]
    fn test_op_hash160() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![Token::OpCode(OP_0), Token::OpCode(OP_HASH160)];
        let result = script_vm.execute_script(&instr);
        assert_eq!(
            result.unwrap(),
            hex::decode("b472a266d0bd89c13706a4132ccfb16f7c3b9fcb").unwrap(),
        );
    }

    #[test]
    fn test_op_checkverify() {
        // https://mempool.space/tx/f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
        let tx_hex = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        // https://mempool.space/tx/0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9
        let prev_tx_hex = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0134ffffffff0100f2052a0100000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
        let tx = decode_to_tx(&tx_hex).unwrap();
        let prev_tx = decode_to_tx(&prev_tx_hex).unwrap();
        let mut map = HashMap::new();
        map.insert(tx.inputs[0].to_utxo_key(), prev_tx.outputs[0].clone());
        let context = TransactionContext {
            tx: tx.clone(),
            prev_outputs: map,
        };

        // P2PK script
        // https://mempool.space/tx/f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
        let script_sig_hex = "47304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901";
        let bytes = hex::decode(script_sig_hex).unwrap();
        let mut bytes_slice = bytes.as_slice();
        let unlocking_script = tokenize(&mut bytes_slice, bytes.len()).unwrap();

        let pubkey = "0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3";
        let mut script_vm = ScriptInterpreter::with_context(context.clone());
        let good_locking_script = vec![
            Token::OpCode(OP_PUSHBYTES_65),
            Token::Input(hex::decode(pubkey).unwrap()),
            Token::OpCode(OP_CHECKSIG),
        ];
        let _ = script_vm.execute_script(&unlocking_script);
        let result = script_vm.execute_script(&good_locking_script);
        assert_eq!(result.unwrap(), u64::to_le_bytes(1).to_vec());

        let mut script_vm = ScriptInterpreter::with_context(context.clone());
        let bad_locking_script = vec![
            Token::OpCode(OP_PUSHBYTES_65),
            Token::Input(hex::decode("3411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3").unwrap()),
            Token::OpCode(OP_CHECKSIG),
        ];
        let _ = script_vm.execute_script(&unlocking_script);
        let result = script_vm.execute_script(&bad_locking_script);
        assert_eq!(result.unwrap(), u64::to_le_bytes(0).to_vec());
    }

    #[test]
    fn test_op_if_else() {
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_IF),
            Token::OpCode(OP_2),
            Token::OpCode(OP_ENDIF),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(2).to_vec());

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_0),
            Token::OpCode(OP_IF),
            Token::OpCode(OP_2),
            Token::OpCode(OP_ELSE),
            Token::OpCode(OP_3),
            Token::OpCode(OP_ENDIF),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(3).to_vec());

        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_IF),
            Token::OpCode(OP_2),
            Token::OpCode(OP_ELSE),
            Token::OpCode(OP_3),
            Token::OpCode(OP_ENDIF),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(2).to_vec());

        // IF_OP
        //     IF_OP
        //         2
        //     ELSE
        //         3
        //     ENDIF
        // ELSE
        //     1
        // ENDIF
        let mut script_vm = ScriptInterpreter::new();
        let instr = vec![
            Token::OpCode(OP_1),
            Token::OpCode(OP_IF),
            Token::OpCode(OP_0),
            Token::OpCode(OP_IF),
            Token::OpCode(OP_2),
            Token::OpCode(OP_ELSE),
            Token::OpCode(OP_3),
            Token::OpCode(OP_ENDIF),
            Token::OpCode(OP_ELSE),
            Token::OpCode(OP_1),
            Token::OpCode(OP_ENDIF),
        ];
        let result = script_vm.execute_script(&instr);
        assert_eq!(result.unwrap(), u64::to_le_bytes(3).to_vec());
    }
}
