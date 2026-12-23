//! pq-signer: off-chain ML-DSA-65 approval signer for the Testudo
//! governor. Mirrors the payload format in contracts/governor.
//!
//! Usage:
//!   pq-signer keygen <seed-file>            # writes seed (hex, 0600), prints pubkey hex
//!   pq-signer pubkey <seed-file>            # prints pubkey hex
//!   pq-signer sign <seed-file> <governor-strkey> <tag> <wasm-hash-hex> <nonce>
//!                                           # upgrade approval, prints signature hex
//!   pq-signer sign-create <seed-file> <governor-strkey> <tag> <wasm-hash-hex> <nonce>
//!                                           # create-fleet approval
//!   pq-signer sign-rotate <seed-file> <governor-strkey> <new-seed-file> <nonce>
//!                                           # key-rotation approval (current key signs)
//!
//! The seed file is a local testnet secret: keep it in .local/,
//! never commit or push it.
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use std::io::Read;

const CONTEXT: &[u8] = b"testudo-upgrade-v1";
const CREATE_CONTEXT: &[u8] = b"testudo-create-fleet-v1";
const ROTATE_CONTEXT: &[u8] = b"testudo-rotate-key-v1";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

fn load_signer(seed_file: &str) -> ExpandedSigningKey<MlDsa65> {
    let seed_hex = std::fs::read_to_string(seed_file).expect("read seed file");
    let seed = hex_decode(&seed_hex);
    assert_eq!(seed.len(), 32, "seed must be 32 bytes");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&seed);
    ExpandedSigningKey::from_seed(&arr.into())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => {
            let seed_file = &args[2];
            let mut seed = [0u8; 32];
            std::fs::File::open("/dev/urandom")
                .unwrap()
                .read_exact(&mut seed)
                .unwrap();
            std::fs::write(seed_file, hex_encode(&seed)).expect("write seed file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(seed_file, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let signer = ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
            println!("{}", hex_encode(&signer.verifying_key().encode()));
        }
        Some("pubkey") => {
            let signer = load_signer(&args[2]);
            println!("{}", hex_encode(&signer.verifying_key().encode()));
        }
        Some(cmd @ ("sign" | "sign-create")) => {
            let signer = load_signer(&args[2]);
            let governor = &args[3];
            let tag = &args[4];
            let wasm_hash = hex_decode(&args[5]);
            assert_eq!(wasm_hash.len(), 32, "wasm hash must be 32 bytes");
            let nonce: u64 = args[6].parse().expect("nonce u64");
            // Payloads mirrored from contracts/governor/src/lib.rs
            // upgrade_payload()/create_payload(). Keep in sync.
            let (domain, context): (&[u8], &[u8]) = if cmd == "sign" {
                (b"testudo-upgrade-v1:", CONTEXT)
            } else {
                (b"testudo-create-fleet-v1:", CREATE_CONTEXT)
            };
            let mut payload = Vec::new();
            payload.extend_from_slice(domain);
            payload.extend_from_slice(governor.as_bytes());
            payload.push(b':');
            payload.extend_from_slice(tag.as_bytes());
            payload.push(b':');
            payload.extend_from_slice(&wasm_hash);
            payload.push(b':');
            payload.extend_from_slice(&nonce.to_be_bytes());
            let signature = signer
                .sign_deterministic(&payload, context)
                .expect("sign");
            println!("{}", hex_encode(&signature.encode()));
        }
        Some("sign-rotate") => {
            let signer = load_signer(&args[2]);
            let governor = &args[3];
            let new_signer = load_signer(&args[4]);
            let nonce: u64 = args[5].parse().expect("nonce u64");
            // Payload mirrored from rotate_payload(). Keep in sync.
            let mut payload = Vec::new();
            payload.extend_from_slice(b"testudo-rotate-key-v1:");
            payload.extend_from_slice(governor.as_bytes());
            payload.push(b':');
            payload.extend_from_slice(&new_signer.verifying_key().encode());
            payload.push(b':');
            payload.extend_from_slice(&nonce.to_be_bytes());
            let signature = signer
                .sign_deterministic(&payload, ROTATE_CONTEXT)
                .expect("sign");
            println!("{}", hex_encode(&signature.encode()));
        }
        _ => {
            eprintln!("usage: pq-signer keygen|pubkey <seed-file> | sign|sign-create <seed-file> <governor> <tag> <wasm-hash-hex> <nonce> | sign-rotate <seed-file> <governor> <new-seed-file> <nonce>");
            std::process::exit(2);
        }
    }
}
