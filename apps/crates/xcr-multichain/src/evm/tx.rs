// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! EIP-1559 transactions: building, signing and the ERC-20 transfer call.

use k256::ecdsa::SigningKey;

use super::address::Address;
use super::rlp;
use crate::hash::keccak256;

/// Gas an ether transfer to an ordinary account uses.
pub const TRANSFER_GAS: u64 = 21_000;

/// `transfer(address,uint256)`.
const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// An unsigned type-2 (EIP-1559) transaction. Amounts are in wei.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Address,
    pub value: u128,
    pub data: Vec<u8>,
}

/// A signed transaction ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    /// The bytes `eth_sendRawTransaction` takes.
    pub raw: Vec<u8>,
    /// The transaction hash.
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The private key is not a valid secp256k1 key.
    InvalidKey,
    Signing,
}

impl Eip1559Tx {
    /// Sends `value` wei to `to`.
    pub fn transfer(chain_id: u64, nonce: u64, to: Address, value: u128) -> Self {
        Self {
            chain_id,
            nonce,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0,
            gas_limit: TRANSFER_GAS,
            to,
            value,
            data: Vec::new(),
        }
    }

    /// Sends `amount` smallest units of the ERC-20 `token` to `to`. The gas limit is left at
    /// zero for the caller to fill from an estimate.
    pub fn erc20_transfer(
        chain_id: u64,
        nonce: u64,
        token: Address,
        to: Address,
        amount: u128,
    ) -> Self {
        Self {
            chain_id,
            nonce,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0,
            gas_limit: 0,
            to: token,
            value: 0,
            data: erc20_transfer_data(&to, amount),
        }
    }

    /// The most this transaction can cost in fees, in wei.
    pub fn max_fee(&self) -> u128 {
        self.max_fee_per_gas.saturating_mul(self.gas_limit as u128)
    }

    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp::uint(self.chain_id as u128),
            rlp::uint(self.nonce as u128),
            rlp::uint(self.max_priority_fee_per_gas),
            rlp::uint(self.max_fee_per_gas),
            rlp::uint(self.gas_limit as u128),
            rlp::bytes(&self.to),
            rlp::uint(self.value),
            rlp::bytes(&self.data),
            rlp::list(&[]), // access list
        ]
    }

    /// The transaction without a signature: `0x02 || rlp(fields)`.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut payload = vec![0x02];
        payload.extend(rlp::list(&self.fields()));
        payload
    }

    /// The hash that is signed: `keccak256(0x02 || rlp(fields))`.
    pub fn signing_hash(&self) -> [u8; 32] {
        keccak256(&self.unsigned_bytes())
    }

    pub fn sign(&self, private_key: &[u8; 32]) -> Result<SignedTx, SignError> {
        let (r, s, y_parity) = sign_hash(private_key, &self.signing_hash())?;
        let mut fields = self.fields();
        fields.push(rlp::uint(y_parity as u128));
        fields.push(rlp::bytes(trim(&r)));
        fields.push(rlp::bytes(trim(&s)));
        let mut raw = vec![0x02];
        raw.extend(rlp::list(&fields));
        let hash = keccak256(&raw);
        Ok(SignedTx { raw, hash })
    }
}

/// Signs a 32-byte hash, returning `r`, `s` (in the lower half of the curve order, as Ethereum
/// requires) and the recovery bit.
pub fn sign_hash(
    private_key: &[u8; 32],
    hash: &[u8; 32],
) -> Result<([u8; 32], [u8; 32], u8), SignError> {
    let key = SigningKey::from_bytes(private_key.into()).map_err(|_| SignError::InvalidKey)?;
    let (signature, recovery) = key.sign_prehash_recoverable(hash);
    let bytes = signature.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[..32]);
    s.copy_from_slice(&bytes[32..]);
    Ok((r, s, recovery.is_y_odd() as u8))
}

/// The call data of `transfer(to, amount)`.
pub fn erc20_transfer_data(to: &Address, amount: u128) -> Vec<u8> {
    let mut data = Vec::with_capacity(68);
    data.extend_from_slice(&ERC20_TRANSFER_SELECTOR);
    data.extend_from_slice(&pad_address(to));
    data.extend_from_slice(&pad_u128(amount));
    data
}

/// An address as a 32-byte ABI word.
pub fn pad_address(address: &Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

/// An unsigned integer as a 32-byte ABI word.
pub fn pad_u128(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::address;
    use crate::hex;

    // Expected transactions were produced by the Ethereum Foundation's eth-account library
    // for the same key and fields.
    const KEY: &str = "4f7efdb6f999e8f90d09f23c84c9c404f297c92d790dab48307959f3b9fc9cce";
    const TO: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

    fn key() -> [u8; 32] {
        hex::decode_array(KEY).unwrap()
    }

    #[test]
    fn ether_transfer_on_mainnet() {
        let mut tx = Eip1559Tx::transfer(1, 0, address::parse(TO).unwrap(), 10u128.pow(18));
        tx.max_priority_fee_per_gas = 1_500_000_000;
        tx.max_fee_per_gas = 30_000_000_000;
        let signed = tx.sign(&key()).unwrap();
        assert_eq!(
            hex::encode(&signed.raw),
            "02f87301808459682f008506fc23ac00825208945aaeb6053f3e94c9b9a09f33669435e7ef1beaed880de0b6b3a764000080c001a0e9146718478d2af2db979aeb09084cab5e0ad4914af325302d54fb500237de13a07b979875c86b5bdf03ab45e6665591dd72ef49a0981d2d3734092e511136b51f"
        );
        assert_eq!(
            hex::encode(&signed.hash),
            "9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c"
        );
        assert_eq!(tx.max_fee(), 21_000 * 30_000_000_000);
    }

    /// A value above 64 bits, a zero tip and a multi-byte nonce and chain id.
    #[test]
    fn large_ether_transfer_on_arbitrum() {
        let mut tx = Eip1559Tx::transfer(
            42_161,
            300,
            address::parse(TO).unwrap(),
            123_456_789_012_345_678_901_234_567,
        );
        tx.max_fee_per_gas = 100_000_000;
        let signed = tx.sign(&key()).unwrap();
        assert_eq!(
            hex::encode(&signed.raw),
            "02f87582a4b182012c808405f5e100825208945aaeb6053f3e94c9b9a09f33669435e7ef1beaed8b661efdf158f2a82c9f4b8780c080a0230762fc3abf5d29a2fefa98fa1489041d3b09254f3c962e566986eb20be565ca00b5093879b742ccf0d3b22b9b26fe42293ae63369020f34c4179323d58a44dcf"
        );
        assert_eq!(
            hex::encode(&signed.hash),
            "4b1d9d2205ffc698269394b11849674cbecb0fd6eeb4f0e35614a30a0322f725"
        );
    }

    #[test]
    fn usdc_transfer_on_base() {
        let token = address::parse("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
        let mut tx =
            Eip1559Tx::erc20_transfer(8453, 7, token, address::parse(TO).unwrap(), 12_500_000);
        assert_eq!(
            hex::encode(&tx.data),
            "a9059cbb0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed0000000000000000000000000000000000000000000000000000000000bebc20"
        );
        tx.max_priority_fee_per_gas = 1_000_000;
        tx.max_fee_per_gas = 50_000_000;
        tx.gas_limit = 78_000;
        let signed = tx.sign(&key()).unwrap();
        assert_eq!(
            hex::encode(&signed.raw),
            "02f8b182210507830f42408402faf080830130b094833589fcd6edb6e08f4c7c32d4f71b54bda0291380b844a9059cbb0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed0000000000000000000000000000000000000000000000000000000000bebc20c080a0f3805aac9f67c63afb5989323e1eb58dce43f731ac1b42cf868fbee3a4f7fe06a025c4948bcd473b0b517948f4ade63d8549cd306ae6cdb20dffe00d632394278b"
        );
        assert_eq!(
            hex::encode(&signed.hash),
            "61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df"
        );
    }

    #[test]
    fn invalid_key_is_refused() {
        let tx = Eip1559Tx::transfer(1, 0, [0u8; 20], 1);
        assert_eq!(tx.sign(&[0u8; 32]), Err(SignError::InvalidKey));
        assert_eq!(tx.sign(&[0xff; 32]), Err(SignError::InvalidKey));
    }
}
