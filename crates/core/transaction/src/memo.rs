use anyhow::anyhow;
use penumbra_sdk_keys::Address;
use penumbra_sdk_proto::{core::transaction::v1 as pbt, DomainType};
use penumbra_sdk_txhash::{EffectHash, EffectingData};
use quartz_crypto::encrypt::{Memo, MEMO_CIPHERTEXT_SIZE, MEMO_TEXT_SIZE};

pub const MEMO_CIPHERTEXT_LEN_BYTES: usize = MEMO_CIPHERTEXT_SIZE;
/// The longest memo text, in bytes.
pub const MAX_MEMO_TEXT_LEN: usize = MEMO_TEXT_SIZE;

/// The key a memo is encrypted with; it travels inside every real output note
/// of the transaction.
pub type MemoKey = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoCiphertext(pub Vec<u8>);

impl EffectingData for MemoCiphertext {
    fn effect_hash(&self) -> EffectHash {
        EffectHash::from_proto_effecting_data(&self.to_proto())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoPlaintext {
    return_address: Address,
    text: String,
}

impl MemoPlaintext {
    pub fn new(return_address: Address, text: String) -> anyhow::Result<Self> {
        anyhow::ensure!(
            text.len() <= MAX_MEMO_TEXT_LEN,
            "memo text is {} bytes; the limit is {MAX_MEMO_TEXT_LEN}",
            text.len()
        );
        Ok(Self {
            return_address,
            text,
        })
    }

    pub fn blank_memo(return_address: Address) -> Self {
        Self {
            return_address,
            text: String::new(),
        }
    }

    pub fn return_address(&self) -> Address {
        self.return_address.clone()
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

impl MemoCiphertext {
    pub fn encrypt(memo_key: MemoKey, memo: &MemoPlaintext) -> anyhow::Result<Self> {
        let memo = Memo {
            return_address: memo.return_address.inner().clone(),
            text: memo.text.clone(),
        };
        Ok(Self(memo.encrypt(memo_key).map_err(|e| anyhow!("{e}"))?))
    }

    pub fn decrypt(&self, memo_key: MemoKey) -> anyhow::Result<MemoPlaintext> {
        let memo = Memo::decrypt(memo_key, &self.0).map_err(|e| anyhow!("{e}"))?;
        Ok(MemoPlaintext {
            return_address: memo.return_address.into(),
            text: memo.text,
        })
    }
}

impl DomainType for MemoCiphertext {
    type Proto = pbt::MemoCiphertext;
}

impl TryFrom<pbt::MemoCiphertext> for MemoCiphertext {
    type Error = anyhow::Error;

    fn try_from(msg: pbt::MemoCiphertext) -> Result<Self, Self::Error> {
        anyhow::ensure!(
            msg.inner.len() == MEMO_CIPHERTEXT_LEN_BYTES,
            "memo ciphertext must be {MEMO_CIPHERTEXT_LEN_BYTES} bytes"
        );
        Ok(Self(msg.inner.to_vec()))
    }
}

impl From<MemoCiphertext> for pbt::MemoCiphertext {
    fn from(msg: MemoCiphertext) -> Self {
        pbt::MemoCiphertext {
            inner: msg.0.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use penumbra_sdk_keys::test_keys;

    use super::*;

    #[test]
    fn memo_round_trip() {
        let memo = MemoPlaintext::new(test_keys::ADDRESS_0.clone(), "hello".into()).expect("memo");
        let ciphertext = MemoCiphertext::encrypt([7; 32], &memo).expect("encrypt");
        assert_eq!(ciphertext.0.len(), MEMO_CIPHERTEXT_LEN_BYTES);
        assert_eq!(ciphertext.decrypt([7; 32]).expect("decrypt"), memo);
        assert!(ciphertext.decrypt([8; 32]).is_err());
        let proto: pbt::MemoCiphertext = ciphertext.clone().into();
        assert_eq!(MemoCiphertext::try_from(proto).expect("decode"), ciphertext);
    }

    #[test]
    fn long_memo_is_refused() {
        let text = "x".repeat(MAX_MEMO_TEXT_LEN + 1);
        assert!(MemoPlaintext::new(test_keys::ADDRESS_0.clone(), text).is_err());
    }
}
