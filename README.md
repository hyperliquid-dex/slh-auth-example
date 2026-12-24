# SLH-DSA authentication on Hyperliquid testnet

On Hyperliquid testnet, an address can set an SLH-DSA-SHA2-128s ([FIPS 205])
public key in addition to its ECDSA key. Every action that the address signs
must then be sent to `/core` with a signature of each key, and every HyperEVM
transaction of the address with `eth_sendRawTransaction2`.

This example sets such a key, then sends actions and a HyperEVM transaction
signed with both.

> [!WARNING]
> The SLH-DSA secret key is saved unencrypted as `slh-<address>.pem` in the
> current directory. **Back it up while the key is set**: without it, the
> address can no longer sign actions, including the one that clears the key.

## Usage

```sh
export HL_PRIVATE_KEY=0x...
cargo run --release --locked -- noop
```

| Command      | What it does                                                        |
| ------------ | ------------------------------------------------------------------- |
| `noop`       | Sends an action that does nothing. This is the default.             |
| `send-asset` | Moves 20 USDC from the spot to the perp balance of the address      |
| `order`      | Places a post-only buy of ETH at half the market price, then cancels it. Needs USDC in the perp balance. |
| `evm-send`   | Moves 0.001 HYPE from HyperEVM to the spot balance of the address. Needs HYPE on HyperEVM for the transfer and the gas. |
| `clear`      | Clears the SLH-DSA key                                              |

Every command except `clear` first creates and sets an SLH-DSA key if the
address has none. Set `HL_API_URL` to use another API server and `HL_EVM_URL`
to use another HyperEVM JSON-RPC server.

## OpenSSL

SLH-DSA needs OpenSSL 3.5 or newer, so the `vendored` feature of the `openssl`
crate builds a copy from source and links it into the program. To use an OpenSSL
of your own, set `OPENSSL_NO_VENDOR=1` when you build, and `OPENSSL_DIR` if it
is in an unusual place.

## How it works

1. The payload is the MessagePack encoding of the chain (`Testnet`), the user,
   the action, the nonce and the optional `expiresAfter`, in a map under the
   key `a`.
2. The ECDSA key signs the keccak256 hash of `0x19`, `Hyperliquid` and the
   payload.
3. The SLH-DSA key signs the payload itself, with the pure interface of
   FIPS 205 and the context string `Hyperliquid`.
4. The signed action carries both signatures in `auth`, with the `signer` and
   its SLH-DSA public key.

A key is set with a `setAuthState` action, which holds the new public key and
its signature of the key message: the MessagePack encoding of the chain and the
address that signs, in a map under the key `k`.

A HyperEVM transaction is signed with ECDSA as usual. The SLH-DSA key signs the
MessagePack encoding of the raw transaction as binary, in a map under the key
`e`, and both are sent with `eth_sendRawTransaction2`.

[`src/signing.rs`](src/signing.rs) has the keys, hashes and signatures, and
[`src/main.rs`](src/main.rs) the requests. The example only acts for the address
that signs. The [API documentation] has the fields of each object.

## Tests

```sh
cargo test --release --locked
```

The tests work offline. They reproduce the payloads, ECDSA digests, signatures
and HyperEVM transaction of the examples in the [API documentation].

## License

[MIT](LICENSE)

[FIPS 205]: https://csrc.nist.gov/pubs/fips/205/final
[API documentation]: https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/core-endpoint
