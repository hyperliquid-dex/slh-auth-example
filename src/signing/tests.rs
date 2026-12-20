//! Reproduces, byte for byte, the examples that the exchange endpoint
//! documentation gives under "Set an SLH-DSA key".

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
    let slh = slh_key().prove_possession(&wallet.address).unwrap();
    // The documentation leaves the signature out of the payload.
    let expected = format!(
        "0x85a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16182a474797065ac736574417574685374617465a3736c6882a170d942307861626162616261626162616261626162616261626162616261626162616261626638396266613264323563356330323734336232663365393135353762646536a173c51eb0{}a16ecf0000019b76daa800",
        hex::encode(&slh.slh_signature)
    );
    let action = Action::SetAuthState { slh: Some(slh) };
    let (payload, digest) = payload(&wallet, &action, T0, None);
    assert_eq!(payload, expected);
    assert_eq!(
        digest,
        "0xdcee40d326890338ece238633715daaddd42b7fe4d7c383177752be764276713"
    );

    check(
        sign_request(&wallet, None, action, T0, None).unwrap(),
        json!({"a":{"type":"setAuthState","slh":{"p":PUBLIC_KEY,"s":"<key signature>"}},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600000u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0x40e2f087616d6655065982383eac0cb5c98648ca6ff6f23a970e32c93f2075a","s":"0x3bdfc4325adb5877efe90f85c9fd844bc514d1e4c9124980ddca5c073a88294a","v":27},"s":null}}}),
        [
            None,
            Some("0x60ffd59f4e3e525e6ba4b7f9a3a283861a10dba721563243f7070cedd4076c08"),
        ],
    );
}

#[test]
fn noop_with_expires_after() {
    let (wallet, expires_after) = (wallet(), Some(T0 + 60_000));
    let (payload, digest) = payload(&wallet, &Action::Noop, T0 + 1, expires_after);
    assert_eq!(
        payload,
        "0x86a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16181a474797065a46e6f6f70a16ecf0000019b76daa801a165cf0000019b76db9260"
    );
    assert_eq!(
        digest,
        "0xb59803549e8002d56962060bb977c1d5a1088ae5d914cbd0a84df8aac9a83315"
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
        json!({"a":{"type":"noop"},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600001u64,"e":1767225660000u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0xf5319b23e7f431b18fd3a9f662a76712400dedcd8a2fa1737e5d7f5410c48990","s":"0x1e7672e00cc046cb7096e2e9b890488239922dfa82933c06fc2e5097609d9a18","v":28},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0xc59d675640210cae2ff1917f1f401dec0827a714fac1dfad47cf03ac231c01c9"),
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
        "0x85a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a1618aa474797065a973656e644173736574b07369676e6174757265436861696e4964a730783636656565b068797065726c6971756964436861696ea7546573746e6574ab64657374696e6174696f6ed92a307830303030303030303030303030303030303030303030303030303030303030303030303030303032a9736f75726365446578a0ae64657374696e6174696f6e446578a0a5746f6b656ed927555344433a30786562363265656533363835666334633433393932666562636439653735343433a6616d6f756e74a3312e35ae66726f6d5375624163636f756e74a0a56e6f6e6365cf0000019b76daa802a16ecf0000019b76daa802"
    );
    assert_eq!(
        digest,
        "0x294ead4817535d7bf9238ad9dd69bd013e46d5a1caec371ded2e3bb62de75035"
    );

    check(
        sign_request(&wallet, Some(&slh_key()), action(), T0 + 2, None).unwrap(),
        json!({"a":{"type":"sendAsset","signatureChainId":"0x66eee","hyperliquidChain":"Testnet","destination":"0x0000000000000000000000000000000000000002","sourceDex":"","destinationDex":"","token":USDC,"amount":"1.5","fromSubAccount":"","nonce":1767225600002u64},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600002u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0x93e290c355d6c95fc50d7316d0fe4176672ba9f68be4e60e851101ae6fd27e0","s":"0x12a65900bfa917d8ad148d622885dde049d97a624492b2ee4ff5cb6756fb083a","v":27},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0x2a98dbab1d79e9f09235308f1d582407bb11489e033e2e599a28992cc18838fb"),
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
        "0x85a163a7546573746e6574a16ba16da175d92a307835303530613466346233663933333863333437326463633031613837633736613134346233633963a16183a474797065a56f72646572a66f72646572739186a16100a162c3a170a431303030a173a3302e31a172c2a17481a56c696d697481a3746966a3477463a867726f7570696e67a26e61a16ecf0000019b76daa803"
    );
    assert_eq!(
        digest,
        "0xdee3f6ab8302a5fcfad2f78cbd0639ab969bfee90b21cdfc0d7375b75f3ae704"
    );

    check(
        sign_request(&wallet, None, action, T0 + 3, None).unwrap(),
        json!({"a":{"type":"order","orders":[{"a":0,"b":true,"p":"1000","s":"0.1","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"},"k":"m","u":"0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c","n":1767225600003u64,"A":{"1":{"S":"0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c","e":{"r":"0xe1eba308890ffe99916c01341f0769517ace3ae1d40be3253a42e818a807f1a6","s":"0x1af41428f98b42c75d0edbdd41735e6277a4ac0bd230f7e9b503b3473ba17636","v":27},"s":null}}}),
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
        "0x85a163a7546573746e6574a16ba16da175d92a307831613634326630653363336166353435653761636264333862303732353162333939303931346631a16182a474797065ac736574417574685374617465a3736c68c0a16ecf0000019b76daa804"
    );
    assert_eq!(
        digest,
        "0xe34e33a27edf6624c248a6d09a149d0c1fd45bf741e446e77f52c03b8b493b9e"
    );

    check(
        sign_request(&wallet, Some(&slh_key()), action, T0 + 4, None).unwrap(),
        json!({"a":{"type":"setAuthState","slh":null},"k":"m","u":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","n":1767225600004u64,"A":{"1":{"S":"0x1a642f0e3c3af545e7acbd38b07251b3990914f1","e":{"r":"0xccac3719e49ebb3b199236f60ab6905d5e62c205bcbcae1cf615f3ab5e7cf7f1","s":"0x57fed34bd24c47efc11ba922b0f5683fbbf11363de0835df54d316c7cc46638","v":27},"s":{"p":PUBLIC_KEY,"s":"<signature>"}}}}),
        [
            Some("0x5bdfed9536deda0ccdaec6599f1b289d52d9b847cd1db078a27a4b9f8dbce94a"),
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
