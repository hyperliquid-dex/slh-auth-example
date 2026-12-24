//! Keys, hashing and signatures for signed actions on `/core` and for
//! HyperEVM transactions.

use openssl::{
    asn1::Asn1Object,
    base64,
    md::Md,
    md_ctx::MdCtx,
    pkey::{Id, PKey, Private},
};
use secp256k1::{Message, PublicKey, SecretKey, ecdsa::RecoverableSignature};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;

pub type Error = Box<dyn std::error::Error>;
pub type Result<T> = std::result::Result<T, Error>;
pub type Address = [u8; 20];

/// The FIPS 205 context string that Hyperliquid uses.
const SLH_CONTEXT: &[u8] = b"Hyperliquid";
const SLH_SIGNATURE_LEN: usize = 7_856;

/// The ECDSA key signs the keccak256 hash of this and the payload.
const ECDSA_PREFIX: &[u8] = b"\x19Hyperliquid";

/// Everything that is signed is the MessagePack encoding of a map with one
/// key, which says what it holds: `a` for an action, `k` for a key message and
/// `e` for a HyperEVM transaction.
fn encode(kind: &str, value: &impl Serialize) -> Result<Vec<u8>> {
    Ok(rmp_serde::to_vec_named(&BTreeMap::from([(kind, value)]))?)
}

pub fn keccak256(data: &[u8]) -> Result<[u8; 32]> {
    let md = Md::fetch(None, "KECCAK-256", None)?;
    let mut ctx = MdCtx::new()?;
    ctx.digest_init(&md)?;
    ctx.digest_update(data)?;
    let mut out = [0; 32];
    ctx.digest_final(&mut out)?;
    Ok(out)
}

pub fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

/// An action, sent as JSON and signed as MessagePack with the fields in the
/// same order.
#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Action {
    /// Sets the SLH-DSA key of the signer, or clears it if `slh` is `None`.
    SetAuthState {
        slh: Option<SlhAuth>,
    },
    /// Does nothing except use up its nonce.
    Noop,
    Order {
        orders: Vec<Order>,
        grouping: &'static str,
    },
    Cancel {
        cancels: Vec<Cancel>,
    },
    /// Moves a token between users, and between spot and the perp DEXs. The
    /// fields are those of its EIP-712 type on `/exchange`.
    SendAsset {
        /// Any value: `/core` uses neither this field nor the next.
        signature_chain_id: &'static str,
        hyperliquid_chain: &'static str,
        destination: String,
        source_dex: String,
        destination_dex: String,
        token: String,
        amount: String,
        from_sub_account: String,
        /// Must equal the nonce of the signed action.
        nonce: u64,
    },
}

/// Prices and sizes are decimal strings without trailing zeros.
#[derive(Serialize)]
pub struct Order {
    #[serde(rename = "a")]
    pub asset: u32,
    #[serde(rename = "b")]
    pub is_buy: bool,
    #[serde(rename = "p")]
    pub price: String,
    #[serde(rename = "s")]
    pub size: String,
    #[serde(rename = "r")]
    pub reduce_only: bool,
    #[serde(rename = "t")]
    pub order_type: OrderType,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderType {
    /// `tif` is `Alo` (post only), `Ioc` or `Gtc`.
    Limit { tif: &'static str },
}

#[derive(Serialize)]
pub struct Cancel {
    #[serde(rename = "a")]
    pub asset: u32,
    #[serde(rename = "o")]
    pub order_id: u64,
}

impl Action {
    pub fn send_asset(
        destination: &Address,
        source_dex: &str,
        destination_dex: &str,
        token: &str,
        amount: &str,
        nonce: u64,
    ) -> Self {
        Action::SendAsset {
            signature_chain_id: "0x66eee",
            hyperliquid_chain: "Testnet",
            destination: hex0x(destination),
            source_dex: source_dex.into(),
            destination_dex: destination_dex.into(),
            token: token.into(),
            amount: amount.into(),
            from_sub_account: String::new(),
            nonce,
        }
    }
}

/// `slhAuth`, and the `slh` field of a `setAuthState` action.
#[derive(Serialize)]
pub struct SlhAuth {
    /// 0x-prefixed hexadecimal.
    #[serde(rename = "p")]
    slh_pub_key: String,
    #[serde(rename = "s", serialize_with = "base64_or_binary")]
    slh_signature: Vec<u8>,
}

/// Standard base64 with padding in JSON, binary in MessagePack.
fn base64_or_binary<S: Serializer>(bytes: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&base64::encode_block(bytes))
    } else {
        s.serialize_bytes(bytes)
    }
}

// ---------------------------------------------------------------------------
// SLH-DSA-SHA2-128s (FIPS 205)
// ---------------------------------------------------------------------------

pub struct SlhKey(PKey<Private>);

impl SlhKey {
    /// OpenSSL's identifier of the parameter set. Looked up by name because the
    /// `openssl` crate has no constant for SLH-DSA yet.
    fn id() -> Result<Id> {
        let nid = Asn1Object::from_str("SLH-DSA-SHA2-128s")
            .map_err(|_| "this OpenSSL has no SLH-DSA: version 3.5 or newer is required")?
            .nid();
        Ok(Id::from_raw(nid.as_raw()))
    }

    pub fn generate() -> Result<Self> {
        let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(Self::id()?)?;
        ctx.keygen_init()?;
        Ok(Self(ctx.keygen()?))
    }

    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self(PKey::private_key_from_pem(pem)?))
    }

    /// PKCS#8, unencrypted.
    pub fn to_pem(&self) -> Result<Vec<u8>> {
        Ok(self.0.private_key_to_pem_pkcs8()?)
    }

    pub fn public_key(&self) -> Result<String> {
        Ok(hex0x(&self.0.raw_public_key()?))
    }

    /// Signs with the pure interface of FIPS 205, which passing no digest
    /// selects.
    fn sign(&self, message: &[u8]) -> Result<SlhAuth> {
        let mut ctx = MdCtx::new()?;
        let params = ctx.digest_sign_init(None, &self.0)?;
        params.set_context_string(SLH_CONTEXT)?;
        #[cfg(test)]
        tests::make_deterministic(params);
        let mut signature = Vec::new();
        ctx.digest_sign_to_vec(message, &mut signature)?;
        if signature.len() != SLH_SIGNATURE_LEN {
            return Err("the key is not an SLH-DSA-SHA2-128s key".into());
        }
        Ok(SlhAuth {
            slh_pub_key: self.public_key()?,
            slh_signature: signature,
        })
    }

    /// The signature of a key being set, over the key message.
    pub fn prove_possession(&self, signer: &Address) -> Result<SlhAuth> {
        self.sign(&key_message(signer)?)
    }
}

/// What a new key signs: the chain and the address that signs the action.
fn key_message(signer: &Address) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct KeyMessage {
        #[serde(rename = "c")]
        chain: &'static str,
        #[serde(rename = "u")]
        user: String,
    }
    let message = KeyMessage {
        chain: "Testnet",
        user: hex0x(signer),
    };
    encode("k", &message)
}

// ---------------------------------------------------------------------------
// ECDSA
// ---------------------------------------------------------------------------

pub struct Wallet {
    key: SecretKey,
    pub address: Address,
}

/// An ECDSA signature, with `r` and `s` as 0x-prefixed hexadecimal without
/// leading zeros.
#[derive(Serialize)]
struct Rsv {
    r: String,
    s: String,
    v: u8,
}

impl Wallet {
    pub fn from_hex(key: &str) -> Result<Self> {
        let key = key.trim();
        let mut bytes = [0; 32];
        hex::decode_to_slice(key.strip_prefix("0x").unwrap_or(key), &mut bytes)?;
        let key = SecretKey::from_secret_bytes(bytes)?;
        // The address is the end of the hash of the public key, without the
        // 0x04 byte that marks the key as uncompressed.
        let public = PublicKey::from_secret_key(&key).serialize_uncompressed();
        let address = keccak256(&public[1..])?[12..].try_into()?;
        Ok(Self { key, address })
    }

    /// Signs a hash directly. Returns the recovery id, 0 or 1, and `r || s`
    /// with `s` in its canonical (low) form.
    fn sign_digest(&self, digest: [u8; 32]) -> (u8, [u8; 64]) {
        let signature =
            RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(digest), &self.key);
        let (recovery_id, rs) = signature.serialize_compact();
        (recovery_id.to_u8(), rs)
    }

    fn sign(&self, digest: [u8; 32]) -> Rsv {
        let (recovery_id, rs) = self.sign_digest(digest);
        let number = |bytes| format!("0x{}", hex::encode(bytes).trim_start_matches('0'));
        Rsv {
            r: number(&rs[..32]),
            s: number(&rs[32..]),
            v: 27 + recovery_id,
        }
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// A signed action: the body of a request to `/core`.
#[derive(Serialize)]
pub struct SignedAction {
    #[serde(rename = "a")]
    action: Action,
    /// Always `m` (master): this example only acts for the signer.
    #[serde(rename = "k")]
    user_kind: &'static str,
    #[serde(rename = "u")]
    user: String,
    #[serde(rename = "n")]
    nonce: u64,
    #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
    expires_after: Option<u64>,
    #[serde(rename = "A")]
    auth: Auth,
}

/// Sent as `{"1": {...}}`: the key is the type of the authentication.
#[derive(Serialize)]
enum Auth {
    #[serde(rename = "1")]
    V1 {
        #[serde(rename = "S")]
        signer: String,
        #[serde(rename = "e")]
        ecdsa_signature: Rsv,
        /// Null if the signer has no SLH-DSA key.
        #[serde(rename = "s")]
        slh_auth: Option<SlhAuth>,
    },
}

/// What both keys sign, as MessagePack with the fields in this order.
#[derive(Serialize)]
struct Payload<'a, A> {
    #[serde(rename = "c")]
    chain: &'static str,
    #[serde(rename = "k")]
    user_kind: &'static str,
    #[serde(rename = "u")]
    user: &'a str,
    #[serde(rename = "a")]
    action: &'a A,
    #[serde(rename = "n")]
    nonce: u64,
    #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
    expires_after: Option<u64>,
}

impl<'a, A: Serialize> Payload<'a, A> {
    /// The payload of an action that `signer` sends for itself.
    fn encode(
        signer: &'a str,
        action: &'a A,
        nonce: u64,
        expires_after: Option<u64>,
    ) -> Result<Vec<u8>> {
        let payload = Self {
            chain: "Testnet",
            user_kind: "m",
            user: signer,
            action,
            nonce,
            expires_after,
        };
        encode("a", &payload)
    }
}

fn ecdsa_digest(payload: &[u8]) -> Result<[u8; 32]> {
    keccak256(&[ECDSA_PREFIX, payload].concat())
}

/// Signs an action. `slh` is the key that is set for the address of `wallet`,
/// or `None` if it has none.
pub fn sign_request(
    wallet: &Wallet,
    slh: Option<&SlhKey>,
    action: Action,
    nonce: u64,
    expires_after: Option<u64>,
) -> Result<SignedAction> {
    let signer = hex0x(&wallet.address);
    let payload = Payload::encode(&signer, &action, nonce, expires_after)?;
    let auth = Auth::V1 {
        ecdsa_signature: wallet.sign(ecdsa_digest(&payload)?),
        // SLH-DSA signs the payload itself.
        slh_auth: slh.map(|key| key.sign(&payload)).transpose()?,
        signer: signer.clone(),
    };
    Ok(SignedAction {
        action,
        user_kind: "m",
        user: signer,
        nonce,
        expires_after,
        auth,
    })
}

// ---------------------------------------------------------------------------
// HyperEVM
// ---------------------------------------------------------------------------

/// HyperEVM testnet.
const EVM_CHAIN_ID: u64 = 998;

/// An EIP-1559 transaction that moves HYPE, without data or access list.
pub struct Transfer {
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Address,
    pub value: u128,
}

impl Transfer {
    /// The fields that the ECDSA key signs, each in RLP.
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(&EVM_CHAIN_ID.to_be_bytes()),
            rlp_uint(&self.nonce.to_be_bytes()),
            rlp_uint(&self.max_priority_fee_per_gas.to_be_bytes()),
            rlp_uint(&self.max_fee_per_gas.to_be_bytes()),
            rlp_uint(&self.gas_limit.to_be_bytes()),
            rlp_bytes(&self.to),
            rlp_uint(&self.value.to_be_bytes()),
            rlp_bytes(&[]), // data
            rlp_list(&[]),  // access list
        ]
    }
}

/// An EIP-1559 transaction is the type byte 2, then the list of its fields.
fn eip1559(fields: &[Vec<u8>]) -> Vec<u8> {
    [&[2][..], &rlp_list(fields)].concat()
}

/// Signs a transaction of an address that has an SLH-DSA key. Returns the two
/// parameters of `eth_sendRawTransaction2`: the raw transaction, which is
/// signed with ECDSA as usual, and the `slhAuth`.
pub fn sign_transfer(
    wallet: &Wallet,
    slh: &SlhKey,
    transfer: &Transfer,
) -> Result<(Vec<u8>, SlhAuth)> {
    let mut fields = transfer.fields();
    let (recovery_id, rs) = wallet.sign_digest(keccak256(&eip1559(&fields))?);
    fields.extend([
        rlp_uint(&[recovery_id]),
        rlp_uint(&rs[..32]),
        rlp_uint(&rs[32..]),
    ]);
    let raw = eip1559(&fields);
    let slh_auth = slh.sign(&evm_message(&raw)?)?;
    Ok((raw, slh_auth))
}

/// What the SLH-DSA key signs: the raw transaction as MessagePack binary.
fn evm_message(raw: &[u8]) -> Result<Vec<u8>> {
    struct Binary<'a>(&'a [u8]);
    impl Serialize for Binary<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }
    encode("e", &Binary(raw))
}

fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    &bytes[zeros..]
}

/// RLP of an integer, given as big-endian bytes.
fn rlp_uint(bytes: &[u8]) -> Vec<u8> {
    rlp_bytes(without_leading_zeros(bytes))
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [byte] if *byte < 0x80 => vec![*byte],
        _ => rlp_with_length(0x80, bytes),
    }
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    rlp_with_length(0xc0, &items.concat())
}

/// Up to 55 bytes, the length is part of the first byte. Above that, the
/// first byte holds the length of the length that follows it.
fn rlp_with_length(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = if body.len() < 56 {
        vec![first + body.len() as u8]
    } else {
        let length = body.len().to_be_bytes();
        let length = without_leading_zeros(&length);
        [&[first + 55 + length.len() as u8], length].concat()
    };
    out.extend(body);
    out
}

#[cfg(test)]
mod tests;
