//! Reproduces, byte for byte, the examples that the core endpoint
//! documentation gives for setting an SLH-DSA key and for HyperEVM.

use std::ffi::c_uint;

use foreign_types::ForeignTypeRef;
use openssl::pkey_ctx::PkeyCtxRef;
use serde_json::{Value, json};

use super::*;

const PUBLIC_KEY: &str = "0xababababababababababababababababf89bfa2d25c5c02743b2f3e91557bde6";
const T0: u64 = 1767225600000;
const USDC: &str = "USDC:0xeb62eee3685fc4c43992febcd9e75443";

/// Makes OpenSSL use PK.seed as `opt_rand`, like the documentation does.
pub(super) fn make_deterministic(ctx: &mut PkeyCtxRef<Private>) {
    let mut on: c_uint = 1;
    unsafe {
        let params = [
            openssl_sys::OSSL_PARAM_construct_uint(c"deterministic".as_ptr(), &mut on),
            openssl_sys::OSSL_PARAM_construct_end(),
        ];
        let ok = openssl_sys::EVP_PKEY_CTX_set_params(ctx.as_ptr(), params.as_ptr());
        assert_eq!(ok, 1);
    }
}

fn wallet() -> Wallet {
    Wallet::from_hex(&"01".repeat(32)).unwrap()
}

/// SK.seed || SK.prf || PK.seed || PK.root
fn slh_key() -> SlhKey {
    let secret = [
        "01".repeat(16),
        "54".repeat(16),
        PUBLIC_KEY[2..].to_string(),
    ]
    .concat();
    let secret = hex::decode(secret).unwrap();
    SlhKey(PKey::private_key_from_raw_bytes(&secret, SlhKey::id().unwrap()).unwrap())
}

/// Checks a signed action against a documented one, where SLH-DSA signatures
/// appear as placeholders. `slh_hashes` are the documented hashes of the
/// signature in `slhAuth` and of the one in a `setAuthState` action.
fn check(request: SignedAction, documented: Value, slh_hashes: [Option<&str>; 2]) {
    let mut request = serde_json::to_value(request).unwrap();
    let mut take = |path, placeholder| {
        let signature = request.pointer_mut(path)?;
        let bytes = base64::decode_block(signature.as_str().unwrap()).unwrap();
        *signature = json!(placeholder);
        Some(hex0x(&keccak256(&bytes).unwrap()))
    };
    let hashes = [
        take("/A/1/s/s", "<signature>"),
        take("/a/slh/s", "<key signature>"),
    ];
    assert_eq!(hashes.each_ref().map(Option::as_deref), slh_hashes);
    assert_eq!(request, documented);
}

/// The payload of an action of `wallet`, in hexadecimal, and its ECDSA digest.
fn payload<A: Serialize>(
    wallet: &Wallet,
    action: &A,
    nonce: u64,
    expires_after: Option<u64>,
) -> (String, String) {
    let signer = hex0x(&wallet.address);
    let payload = Payload::encode(&signer, action, nonce, expires_after).unwrap();
    let digest = ecdsa_digest(&payload).unwrap();
    (hex0x(&payload), hex0x(&digest))
}

#[test]
fn set_key() {
    let wallet = wallet();
    assert_eq!(
        hex0x(&key_message(&wallet.address).unwrap()),
        "0x81a16b82a163a7546573746e6574a175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631"
    );
    let slh = slh_key().prove_possession(&wallet.address).unwrap();
    // The documentation leaves the signature out of the payload.
    let expected = format!(
        "0x81a16185a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16182a474797065ac736574417574685374617465a3736c6882a170d942307861626162616261626162616261626162616261626162616261626162616261626638396266613264323563356330323734336232663365393135353762646536a173c51eb0{}a16ecf0000019b76daa800",
        hex::encode(&slh.slh_signature)
    );
    let action = Action::SetAuthState { slh: Some(slh) };
    let (payload, digest) = payload(&wallet, &action, T0, None);
    assert_eq!(payload, expected);
    assert_eq!(
        digest,
        "0x3dce798368888ee35961b378b2dc58a17c4519ae688f42a0eec0d1ca43902f46"
    );

    check(
        sign_request(&wallet, None, action, T0, None).unwrap(),
        json!({"a":{"type":"setAuthState","slh":{"p":PUBLIC_KEY,"s":"<key signature>"}},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600000u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0x1ce983640cf82442b7f347d14f32521c15d2855ce6829fb51dc7a3783bb4941a","s":"0x72a619caf45b938033dab7eab443046e0f3ea840428f373e16e668b3f0309d0c","v":28},"s":null}}}),
        [
            None,
            Some("0x9fa290f2f91b7f2296819283eb77e81e904e01eab013ee25fd94104468cbdb55"),
        ],
    );
}

#[test]
fn noop_with_expires_after() {
    let (wallet, expires_after) = (wallet(), Some(T0 + 60_000));
    let (payload, digest) = payload(&wallet, &Action::Noop, T0 + 1, expires_after);
    assert_eq!(
        payload,
        "0x81a16186a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16181a474797065a46e6f6f70a16ecf0000019b76daa801a165cf0000019b76db9260"
    );
    assert_eq!(
        digest,
        "0x78c419ab22533cfcfb2e30dd9b914d6ff2b354bb2a26246e59ceb7e3308c8916"
    );

    check(
        sign_request(
            &wallet,
            Some(&slh_key()),
            Action::Noop,
            T0 + 1,
            expires_after,
        )
        .unwrap(),
        json!({"a":{"type":"noop"},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600001u64,"e":1767225660000u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0xed4ff51f078ea95e2ef717811707931293cd811bcd7daa60f39d47a1d733d682","s":"0xbf3950104e679a756e1c7407fe56b3104404b1f361d36ae1f47043824fb269d","v":27},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0xe19567a4f93442286efeb0fb5c560a118e5977fbb744a80894b94770266baaac"),
            None,
        ],
    );
}

#[test]
fn send_asset() {
    let wallet = wallet();
    let to = [&[0; 19][..], &[2]].concat().try_into().unwrap();
    let action = || Action::send_asset(&to, "", "", USDC, "1.5", T0 + 2);
    let (payload, digest) = payload(&wallet, &action(), T0 + 2, None);
    assert_eq!(
        payload,
        "0x81a16185a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a1618aa474797065a973656e644173736574b07369676e6174757265436861696e4964a730783636656565b068797065726c6971756964436861696ea7546573746e6574ab64657374696e6174696f6ed92a307830303030303030303030303030303030303030303030303030303030303030303030303030303032a9736f75726365446578a0ae64657374696e6174696f6e446578a0a5746f6b656ed927555344433a30786562363265656533363835666334633433393932666562636439653735343433a6616d6f756e74a3312e35ae66726f6d5375624163636f756e74a0a56e6f6e6365cf0000019b76daa802a16ecf0000019b76daa802"
    );
    assert_eq!(
        digest,
        "0xdcf0ddf1c791cfc84a4a545a63f0b2ad6cef10f90f9bba530a2c4c11e923250c"
    );

    check(
        sign_request(&wallet, Some(&slh_key()), action(), T0 + 2, None).unwrap(),
        json!({"a":{"type":"sendAsset","signatureChainId":"0x66eee","hyperliquidChain":"Testnet","destination":"0x0000000000000000000000000000000000000002","sourceDex":"","destinationDex":"","token":USDC,"amount":"1.5","fromSubAccount":"","nonce":1767225600002u64},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600002u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0xf956b39b803d961c8aeaaa1fda54ca0be3989e83537e8e74e5a5e9e3fafb5a8e","s":"0xf69eec08f23e14e9aa20a02188160e2e45eb07ede4299a8aac379b257b6558e","v":27},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0x234d172313ce2c8e6bb8fbb88027ff6a3cd6ecf20221ea2ee85071ade1620131"),
            None,
        ],
    );
}

/// Signed by an address without an SLH-DSA key.
#[test]
fn order() {
    let wallet = Wallet::from_hex(&"02".repeat(32)).unwrap();
    let order = Order {
        asset: 0,
        is_buy: true,
        price: "1000".into(),
        size: "0.1".into(),
        reduce_only: false,
        order_type: OrderType::Limit { tif: "Gtc" },
    };
    let action = Action::Order {
        orders: vec![order],
        grouping: "na",
    };
    let (payload, digest) = payload(&wallet, &action, T0 + 3, None);
    assert_eq!(
        payload,
        "0x81a16185a163a7546573746e6574a16ba16da175d92a307835303530613466346233663933333863333437326463633031613837633736613134346233633963a16183a474797065a56f72646572a66f72646572739186a16100a162c3a170a431303030a173a3302e31a172c2a17481a56c696d697481a3746966a3477463a867726f7570696e67a26e61a16ecf0000019b76daa803"
    );
    assert_eq!(
        digest,
        "0xc4806ed3478295e1d48eeb65f6410951b3bc1a93554dba34c877e8a53b8250cc"
    );

    check(
        sign_request(&wallet, None, action, T0 + 3, None).unwrap(),
        json!({"a":{"type":"order","orders":[{"a":0,"b":true,"p":"1000","s":"0.1","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"},"k":"m","u":"0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c","n":1767225600003u64,"A":{"1":{"S":"0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c","e":{"r":"0xf4f6eec8a44d3013d8140f5d4b057d1e028ea5b7715fad539d63446a4059ec26","s":"0x15092560365d4e0e6610984e04652efff338930f27c239414f3046ae7e984d8b","v":27},"s":null}}}),
        [None, None],
    );
}

#[test]
fn clear_key() {
    let wallet = wallet();
    let action = Action::SetAuthState { slh: None };
    let (payload, digest) = payload(&wallet, &action, T0 + 4, None);
    assert_eq!(
        payload,
        "0x81a16185a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16182a474797065ac736574417574685374617465a3736c68c0a16ecf0000019b76daa804"
    );
    assert_eq!(
        digest,
        "0x0d3cb2d0e568638d2d1a824f2d965cf09957e3cd2b77647b8a407ac94e78e837"
    );

    check(
        sign_request(&wallet, Some(&slh_key()), action, T0 + 4, None).unwrap(),
        json!({"a":{"type":"setAuthState","slh":null},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600004u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0xf01f5481671c309389915996baa441dbca56990495deb35599df8fd70eaefc88","s":"0x78b254128609cdf15b1e2f7119360512998bb85795d1728719ad91607e2be9e4","v":28},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0xededad0e3b3c8a08ecda1385774684e1dedbb6605b9478805420e25fc669c057"),
            None,
        ],
    );
}

#[test]
fn key_survives_pem() {
    let key = SlhKey::generate().unwrap();
    let loaded = SlhKey::from_pem(&key.to_pem().unwrap()).unwrap();
    assert_eq!(loaded.public_key().unwrap(), key.public_key().unwrap());
    assert_eq!(loaded.public_key().unwrap().len(), 66);
}

#[test]
fn evm_transfer() {
    let mut to = [0; 20];
    hex::decode_to_slice("5050a4f4b3f9338c3472dcc01a87c76a144b3c9c", &mut to).unwrap();
    let transfer = Transfer {
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 21_000,
        to,
        value: 1_000_000_000_000_000,
    };
    let raw = "02f8738203e680843b9aca008477359400825208945050a4f4b3f9338c3472dcc01a87c76a144b3c9c\
               87038d7ea4c6800080c080a053a83883ab8164287f73fa0d51b580d099c6449507542ff248d897e984\
               3a5a9ea07a052be24ee1f738bbb4a52e4a2a8c3a15e5cb71cae467eedbdcf370795108df";

    let wallet = wallet();
    assert_eq!(
        hex0x(&wallet.address),
        "0x1a642f0e3c3af545e7acbd38b07251b3990914f1"
    );
    assert_eq!(
        hex0x(&keccak256(&eip1559(&transfer.fields())).unwrap()),
        "0x11e6c87c461cf0c1f8d37d61ec5fe6a7598daf47868ff66891c6329ee12d4b39"
    );
    let (signed, slh_auth) = sign_transfer(&wallet, &slh_key(), &transfer).unwrap();
    assert_eq!(hex::encode(&signed), raw);
    assert_eq!(
        hex0x(&keccak256(&signed).unwrap()),
        "0x3279ec756e0f9c8286fc2eaf09ee823ce0fb19426892c93dc8f449e6a0e98cdf"
    );
    // A map with the key `e`, then `bin 8` of 0x76 bytes.
    assert_eq!(
        hex::encode(evm_message(&signed).unwrap()),
        format!("81a165c476{raw}")
    );
    assert_eq!(slh_auth.slh_pub_key, PUBLIC_KEY);
    assert_eq!(
        hex0x(&keccak256(&slh_auth.slh_signature).unwrap()),
        "0x2aee99b37015a66ed3dc18d019dca00d3f6716c726c80e8c20969289c6b8ba05"
    );
}

/// Lengths of 56 bytes and more are written after the first byte.
#[test]
fn rlp_long() {
    assert_eq!(rlp_bytes(&[7; 55])[..2], [0xb7, 7]);
    assert_eq!(rlp_bytes(&[7; 56])[..3], [0xb8, 56, 7]);
    assert_eq!(rlp_list(&[vec![7; 300]])[..4], [0xf9, 1, 44, 7]);
    assert_eq!(rlp_uint(&[0, 0]), [0x80]);
    assert_eq!(rlp_uint(&[0, 0x80]), [0x81, 0x80]);
}
