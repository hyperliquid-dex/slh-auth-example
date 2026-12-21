//! Sets an SLH-DSA key for a Hyperliquid testnet address, then sends an action
//! signed with both ECDSA and SLH-DSA.
//!
//!     export HL_PRIVATE_KEY=0x...
//!     cargo run --release --locked -- <command>
//!
//! Commands; all but `clear` first set a key if the address has none:
//!
//!     noop         an action that does nothing (the default)
//!     send-asset   move 20 USDC from the spot to the perp balance of the account
//!     order        place an order far from the market, then cancel it
//!     clear        clear the key
//!
//! HL_API_URL overrides the address of the API.

mod signing;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::blocking::Client;
use serde_json::{Value, json};
use signing::{
    Action, Address, Cancel, Order, OrderType, Result, SignedAction, SlhKey, Wallet, hex0x,
    sign_request,
};

const TESTNET_URL: &str = "https://api.hyperliquid-testnet.xyz";

/// USDC on testnet, as `name:tokenId` from the `spotMeta` info request.
const USDC: &str = "USDC:0xeb62eee3685fc4c43992febcd9e75443";

fn main() -> Result<()> {
    let command = env::args().nth(1).unwrap_or_else(|| "noop".into());
    if !["noop", "send-asset", "order", "clear"].contains(&command.as_str()) {
        return Err(format!("unknown command {command:?}").into());
    }
    let wallet = Wallet::from_hex(
        &env::var("HL_PRIVATE_KEY").map_err(|_| "set HL_PRIVATE_KEY to a testnet private key")?,
    )?;
    let api = Api::new()?;
    println!("address      {}", hex0x(&wallet.address));
    let current = api.slh_public_key(&wallet.address)?;
    println!("SLH-DSA key  {}", current.as_deref().unwrap_or("none"));

    if command == "clear" && current.is_none() {
        println!("nothing to clear");
        return Ok(());
    }
    let key = ensure_key(&api, &wallet, current)?;

    // From here on, every action carries both signatures.
    let sign = |action, nonce, expires_after| {
        sign_request(&wallet, Some(&key), action, nonce, expires_after)
    };
    let nonce = now_ms()?;
    let expires_after = Some(nonce + 60_000);
    match command.as_str() {
        "noop" => {
            let response = api.submit(&sign(Action::Noop, nonce, expires_after)?)?;
            println!("noop         {response}");
        }
        "send-asset" => {
            // "" is the default perp DEX.
            let action = Action::send_asset(&wallet.address, "spot", "", USDC, "20", nonce);
            let response = api.submit(&sign(action, nonce, expires_after)?)?;
            println!("sendAsset    {response}");
        }
        "order" => {
            let (asset, price, size) = api.resting_buy("ETH")?;
            println!("order        buy {size} ETH at {price}, post only");
            let order = Order {
                asset,
                is_buy: true,
                price,
                size,
                reduce_only: false,
                order_type: OrderType::Limit { tif: "Alo" },
            };
            let action = Action::Order {
                orders: vec![order],
                grouping: "na",
            };
            let status = api.submit_one(&sign(action, nonce, expires_after)?)?;
            println!("             {status}");
            let order_id = status["resting"]["oid"]
                .as_u64()
                .ok_or("the order is not resting")?;

            let action = Action::Cancel {
                cancels: vec![Cancel { asset, order_id }],
            };
            let nonce = now_ms()?;
            let status = api.submit_one(&sign(action, nonce, Some(nonce + 60_000))?)?;
            println!("cancel       {status}");
        }
        "clear" => {
            // Signed by the key that it clears.
            let action = Action::SetAuthState { slh: None };
            api.submit(&sign(action, nonce, expires_after)?)?;
            api.wait_for_key(&wallet.address, None)?;
            println!(
                "cleared      {} is no longer needed",
                key_path(&wallet).display()
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn key_path(wallet: &Wallet) -> PathBuf {
    format!("slh-{}.pem", hex0x(&wallet.address)).into()
}

/// Returns the SLH-DSA key of the address, after setting one if it has none.
fn ensure_key(api: &Api, wallet: &Wallet, current: Option<String>) -> Result<SlhKey> {
    let path = key_path(wallet);
    if let Some(current) = current {
        let key = load_key(&path)?;
        if key.public_key()? != current {
            return Err(format!("{} is not the key set for the address", path.display()).into());
        }
        return Ok(key);
    }
    let key = load_or_create_key(&path)?;
    let slh = Some(key.prove_possession(&wallet.address)?);
    // No `slhAuth`: the address has no key yet.
    let action = Action::SetAuthState { slh };
    api.submit(&sign_request(wallet, None, action, now_ms()?, None)?)?;
    api.wait_for_key(&wallet.address, Some(&key.public_key()?))?;
    println!("enabled      {}", key.public_key()?);
    Ok(key)
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn load_key(path: &Path) -> Result<SlhKey> {
    let pem = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    SlhKey::from_pem(&pem)
}

/// Saves a new key before it is set: an address whose SLH-DSA secret key is
/// lost can no longer sign actions. On Unix, only the owner can read the file;
/// elsewhere it gets the default permissions of the directory.
fn load_or_create_key(path: &Path) -> Result<SlhKey> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path);
    let mut file = match file {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return load_key(path),
        Err(e) => return Err(e.into()),
    };
    let key = SlhKey::generate()?;
    file.write_all(&key.to_pem()?)?;
    file.sync_all()?;
    println!(
        "secret key   {} (back it up: without it the address cannot sign)",
        path.display()
    );
    Ok(key)
}

struct Api {
    client: Client,
    url: String,
}

impl Api {
    fn new() -> Result<Self> {
        // TLS through the same OpenSSL as the signatures, except on macOS,
        // where it is that of the system.
        let client = Client::builder()
            .tls_backend_native()
            .timeout(Duration::from_secs(30))
            .build()?;
        let url = env::var("HL_API_URL").unwrap_or_else(|_| TESTNET_URL.into());
        Ok(Self { client, url })
    }

    fn post(&self, path: &str, body: &impl serde::Serialize) -> Result<Value> {
        let url = format!("{}{path}", self.url);
        let response = self.client.post(url).json(body).send()?;
        let status = response.status();
        let text = response.text()?;
        if !status.is_success() {
            return Err(format!("{path}: HTTP {status}: {text}").into());
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// The public key that is set for an address, if any.
    fn slh_public_key(&self, user: &Address) -> Result<Option<String>> {
        let state = self.post(
            "/info",
            &json!({"type": "userAuthState", "user": hex0x(user)}),
        )?;
        match state.get("slhPubKey") {
            Some(Value::Null) => Ok(None),
            Some(Value::String(key)) => Ok(Some(key.to_lowercase())),
            _ => Err(format!("unexpected userAuthState response: {state}").into()),
        }
    }

    /// Rejected actions come back as HTTP 200 with `"status": "err"`.
    fn submit(&self, request: &SignedAction) -> Result<Value> {
        let response = self.post("/core", request)?;
        if response["status"] != "ok" {
            return Err(format!("action rejected: {response}").into());
        }
        Ok(response)
    }

    /// Orders and cancels have a status for each item of the batch, where
    /// errors appear although the response as a whole is "ok".
    fn submit_one(&self, request: &SignedAction) -> Result<Value> {
        let response = self.submit(request)?;
        let status = &response["response"]["data"]["statuses"][0];
        if status.is_null() || status.get("error").is_some() {
            return Err(format!("rejected: {response}").into());
        }
        Ok(status.clone())
    }

    /// Asset index, price and size of a buy order at half the mid price, worth
    /// a little over the minimum of $10.
    fn resting_buy(&self, coin: &str) -> Result<(u32, String, String)> {
        let meta = self.post("/info", &json!({"type": "meta"}))?;
        let universe = meta["universe"].as_array().ok_or("no universe in meta")?;
        let index = universe
            .iter()
            .position(|a| a["name"] == coin)
            .ok_or("unknown coin")?;
        let decimals = universe[index]["szDecimals"]
            .as_u64()
            .ok_or("no szDecimals")? as usize;

        let mids = self.post("/info", &json!({"type": "allMids"}))?;
        let mid: f64 = mids[coin].as_str().ok_or("no mid price")?.parse()?;
        // Whole numbers are valid prices for every asset.
        let price = (mid / 2.0).floor();
        if price < 1.0 {
            return Err("this example needs a coin worth over $2".into());
        }
        let unit = 10f64.powi(decimals as i32);
        let size = (12.0 / price * unit).ceil() / unit;
        // Display prints floats without trailing zeros, as orders require.
        Ok((index as u32, price.to_string(), size.to_string()))
    }

    /// A change of key applies from the next block.
    fn wait_for_key(&self, user: &Address, expected: Option<&str>) -> Result<()> {
        for _ in 0..20 {
            if self.slh_public_key(user)?.as_deref() == expected {
                return Ok(());
            }
            sleep(Duration::from_millis(500));
        }
        Err("the change of key was accepted but is not visible after 10 seconds".into())
    }
}
