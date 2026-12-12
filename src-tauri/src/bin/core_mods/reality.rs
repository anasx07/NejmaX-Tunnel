//! Pure-Rust TLS 1.3 REALITY Client for NejmaX Core
//! Compatible with Xray-core REALITY (X25519 + AES-128-GCM-SHA256 / ChaCha20-Poly1305-SHA256).

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy)]
enum AeadCipher {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

struct TrafficKeys {
    cipher: AeadCipher,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(secret: &[u8; 32], cipher_suite: u16) -> Self {
        let iv_vec = hkdf_expand_label(secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);

        let cipher = if cipher_suite == 0x1303 {
            let k = hkdf_expand_label(secret, b"key", b"", 32);
            let mut key = [0u8; 32];
            key.copy_from_slice(&k);
            AeadCipher::ChaCha20Poly1305(key)
        } else {
            let k = hkdf_expand_label(secret, b"key", b"", 16);
            let mut key = [0u8; 16];
            key.copy_from_slice(&k);
            AeadCipher::Aes128Gcm(key)
        };

        Self { cipher, iv, seq: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        n
    }

    fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(content_type);

        let ct_len = (inner.len() + 16) as u16;
        let header = [0x17, 0x03, 0x03, (ct_len >> 8) as u8, (ct_len & 0xff) as u8];
        let nonce_bytes = self.next_nonce();

        let ct = match self.cipher {
            AeadCipher::Aes128Gcm(key) => {
                let aead = Aes128Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
                aead.encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload { msg: &inner, aad: &header },
                )
                .map_err(|_| "AES-GCM encrypt failed".to_string())?
            }
            AeadCipher::ChaCha20Poly1305(key) => {
                let aead = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
                aead.encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                    Payload { msg: &inner, aad: &header },
                )
                .map_err(|_| "ChaCha20 encrypt failed".to_string())?
            }
        };

        let mut out = Vec::with_capacity(5 + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn decrypt_record(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>), String> {
        let nonce_bytes = self.next_nonce();
        let mut pt = match self.cipher {
            AeadCipher::Aes128Gcm(key) => {
                let aead = Aes128Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
                aead.decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload { msg: ciphertext, aad: header },
                )
                .map_err(|_| "AES-GCM decrypt failed".to_string())?
            }
            AeadCipher::ChaCha20Poly1305(key) => {
                let aead = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
                aead.decrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                    Payload { msg: ciphertext, aad: header },
                )
                .map_err(|_| "ChaCha20 decrypt failed".to_string())?
            }
        };

        while pt.last() == Some(&0) {
            pt.pop();
        }
        let ct_type = pt.pop().ok_or_else(|| "Empty TLS inner plaintext".to_string())?;
        Ok((ct_type, pt))
    }
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid PRK");
    let mut okm = vec![0u8; len];
    hk.expand(&info, &mut okm).expect("valid HKDF expand");
    okm
}

fn derive_secret(secret: &[u8], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let v = hkdf_expand_label(secret, label, transcript_hash, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn sha256_empty() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn decode_pbk(pbk: &str) -> Result<[u8; 32], String> {
    let cleaned = pbk.trim().trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(cleaned)
        .map_err(|e| format!("Invalid Reality public key (pbk): {}", e))?;
    if bytes.len() != 32 {
        return Err(format!("Reality pbk must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_sid(sid: &str) -> Result<[u8; 8], String> {
    let cleaned = sid.trim();
    let mut out = [0u8; 8];
    if cleaned.is_empty() {
        return Ok(out);
    }
    let bytes = hex::decode(cleaned).map_err(|e| format!("Invalid Reality shortId (sid): {}", e))?;
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    Ok(out)
}

fn build_client_hello(
    sni: &str,
    client_random: &[u8; 32],
    eph_pub: &[u8; 32],
    server_pbk: &[u8; 32],
    eph_secret: &StaticSecret,
    short_id: &[u8; 8],
) -> Result<Vec<u8>, String> {
    // Build extensions
    let mut exts = Vec::with_capacity(256);

    // 1. server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let sni_list_len = 1 + 2 + sni_bytes.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_groups (0x000a): x25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);

    // 3. signature_algorithms (0x000d)
    let sig_algs: &[u8] = &[
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x08, 0x07, // ed25519
    ];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((2 + sig_algs.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&(sig_algs.len() as u16).to_be_bytes());
    exts.extend_from_slice(sig_algs);

    // 4. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 5. key_share (0x0033): x25519 (0x001d) + 32-byte public key
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(eph_pub);

    // Build ClientHello body (with 32-byte zeroed SessionId placeholder)
    let mut body = Vec::with_capacity(512);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random);
    body.push(32); // session_id length
    let session_id_offset = 4 + body.len(); // offset in full handshake msg
    body.extend_from_slice(&[0u8; 32]); // placeholder

    // Cipher suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x03]);

    // Compression methods: null
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 24-bit length
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // Compute REALITY auth_key = HKDF-SHA256(salt=client_random[0..20], ikm=ECDH(eph_secret, server_pbk), info="REALITY", 16)
    let shared = eph_secret.diffie_hellman(&PublicKey::from(*server_pbk));
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 16];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| "REALITY HKDF expand failed".to_string())?;

    // Plaintext SessionId: [1, 8, 24, 0] + unix_ts_be32 + short_id (8 bytes) = 16 bytes
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut sid_plain = [0u8; 16];
    sid_plain[0] = 1;
    sid_plain[1] = 8;
    sid_plain[2] = 24;
    sid_plain[3] = 0;
    sid_plain[4..8].copy_from_slice(&ts.to_be_bytes());
    sid_plain[8..16].copy_from_slice(short_id);

    // Encrypt SessionId with AES-128-GCM (nonce = client_random[20..32], aad = hs with zeroed session_id)
    let aead = Aes128Gcm::new_from_slice(&auth_key).map_err(|e| e.to_string())?;
    let encrypted_sid = aead
        .encrypt(
            Nonce::from_slice(&client_random[20..32]),
            Payload { msg: &sid_plain, aad: &hs },
        )
        .map_err(|_| "REALITY SessionId encrypt failed".to_string())?;

    hs[session_id_offset..session_id_offset + 32].copy_from_slice(&encrypted_sid);
    Ok(hs)
}

fn parse_server_hello(hs: &[u8]) -> Result<(u16, [u8; 32]), String> {
    if hs.len() < 42 || hs[0] != 0x02 {
        return Err("Invalid TLS ServerHello".to_string());
    }
    let mut pos = 4 + 2 + 32; // header + version + random
    if pos >= hs.len() {
        return Err("Truncated ServerHello".to_string());
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 3 > hs.len() {
        return Err("Truncated ServerHello cipher suite".to_string());
    }
    let cipher_suite = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    pos += 3; // cipher_suite (2) + compression (1)
    if pos + 2 > hs.len() {
        return Err("Missing ServerHello extensions".to_string());
    }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_len).min(hs.len());
    let mut server_pub: Option<[u8; 32]> = None;

    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + len > end {
            break;
        }
        if ext_type == 0x0033 && len >= 36 {
            let group = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let klen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            if group == 0x001d && klen == 32 && pos + 4 + 32 <= end {
                let mut k = [0u8; 32];
                k.copy_from_slice(&hs[pos + 4..pos + 36]);
                server_pub = Some(k);
            }
        }
        pos += len;
    }

    let pub_key = server_pub.ok_or_else(|| "ServerHello missing X25519 key_share".to_string())?;
    Ok((cipher_suite, pub_key))
}

async fn read_tls_record(tcp: &mut TcpStream) -> Result<([u8; 5], Vec<u8>), String> {
    let mut header = [0u8; 5];
    tcp.read_exact(&mut header)
        .await
        .map_err(|e| format!("TLS record header read error: {}", e))?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 18432 {
        return Err(format!("TLS record too large: {}", len));
    }
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body)
        .await
        .map_err(|e| format!("TLS record body read error: {}", e))?;
    Ok((header, body))
}

pub struct RealityStream {
    tcp: TcpStream,
    client_keys: TrafficKeys,
    server_keys: TrafficKeys,
}

impl RealityStream {
    pub async fn connect(
        mut tcp: TcpStream,
        sni: &str,
        pbk: &str,
        sid: &str,
    ) -> Result<Self, String> {
        let server_pbk = decode_pbk(pbk)?;
        let short_id = decode_sid(sid)?;

        let mut rng = rand::rngs::OsRng;
        let mut client_random = [0u8; 32];
        rng.fill_bytes(&mut client_random);
        let mut secret_bytes = [0u8; 32];
        rng.fill_bytes(&mut secret_bytes);
        let eph_secret = StaticSecret::from(secret_bytes);
        let eph_pub = PublicKey::from(&eph_secret);

        let client_hello = build_client_hello(
            sni,
            &client_random,
            eph_pub.as_bytes(),
            &server_pbk,
            &eph_secret,
            &short_id,
        )?;

        // Send ClientHello record
        let mut rec = Vec::with_capacity(5 + client_hello.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
        rec.extend_from_slice(&client_hello);
        tcp.write_all(&rec)
            .await
            .map_err(|e| format!("Failed to send ClientHello: {}", e))?;

        let mut transcript = Sha256::new();
        transcript.update(&client_hello);

        // Read ServerHello
        let (sh_hdr, sh_body) = read_tls_record(&mut tcp).await?;
        if sh_hdr[0] != 0x16 {
            return Err(format!("Expected ServerHello (0x16), got 0x{:02x}", sh_hdr[0]));
        }
        let (cipher_suite, server_key_share) = parse_server_hello(&sh_body)?;
        transcript.update(&sh_body);

        // TLS 1.3 Key Schedule
        let empty_hash = sha256_empty();
        let early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash);
        let hs_shared = eph_secret.diffie_hellman(&PublicKey::from(server_key_share));
        let handshake_secret = hkdf_extract(&derived_early, hs_shared.as_bytes());

        let mut sh_hash = [0u8; 32];
        sh_hash.copy_from_slice(&transcript.clone().finalize());
        let client_hs_secret = derive_secret(&handshake_secret, b"c hs traffic", &sh_hash);
        let server_hs_secret = derive_secret(&handshake_secret, b"s hs traffic", &sh_hash);

        let mut client_hs_keys = TrafficKeys::from_secret(&client_hs_secret, cipher_suite);
        let mut server_hs_keys = TrafficKeys::from_secret(&server_hs_secret, cipher_suite);

        // Read encrypted server handshake records until Server Finished (0x14)
        let mut hs_buf = Vec::new();
        let mut got_server_finished = false;
        while !got_server_finished {
            let (hdr, body) = read_tls_record(&mut tcp).await?;
            if hdr[0] == 0x14 {
                // ChangeCipherSpec — ignore
                continue;
            }
            if hdr[0] != 0x17 {
                return Err(format!("Unexpected TLS record during handshake: 0x{:02x}", hdr[0]));
            }
            let (inner_type, pt) = server_hs_keys.decrypt_record(&hdr, &body)?;
            if inner_type == 0x15 {
                return Err("TLS alert received during Reality handshake".to_string());
            }
            if inner_type == 0x16 {
                hs_buf.extend_from_slice(&pt);
                while hs_buf.len() >= 4 {
                    let msg_type = hs_buf[0];
                    let msg_len =
                        ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
                    if hs_buf.len() < 4 + msg_len {
                        break;
                    }
                    let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                    transcript.update(&msg);
                    if msg_type == 0x14 {
                        got_server_finished = true;
                    }
                }
            }
        }

        // Derive Application Traffic Secrets
        let mut sf_hash = [0u8; 32];
        sf_hash.copy_from_slice(&transcript.clone().finalize());

        let derived_hs = derive_secret(&handshake_secret, b"derived", &empty_hash);
        let master_secret = hkdf_extract(&derived_hs, &[0u8; 32]);
        let client_app_secret = derive_secret(&master_secret, b"c ap traffic", &sf_hash);
        let server_app_secret = derive_secret(&master_secret, b"s ap traffic", &sf_hash);

        // Send ChangeCipherSpec + Client Finished
        let finished_key = hkdf_expand_label(&client_hs_secret, b"finished", b"", 32);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&finished_key).map_err(|e| e.to_string())?;
        mac.update(&sf_hash);
        let verify_data = mac.finalize().into_bytes();

        let mut cfin = Vec::with_capacity(4 + 32);
        cfin.extend_from_slice(&[0x14, 0x00, 0x00, 0x20]);
        cfin.extend_from_slice(&verify_data);
        let cfin_rec = client_hs_keys.encrypt_record(0x16, &cfin)?;

        let mut out = Vec::with_capacity(6 + cfin_rec.len());
        out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        out.extend_from_slice(&cfin_rec);
        tcp.write_all(&out)
            .await
            .map_err(|e| format!("Failed to send Client Finished: {}", e))?;

        Ok(Self {
            tcp,
            client_keys: TrafficKeys::from_secret(&client_app_secret, cipher_suite),
            server_keys: TrafficKeys::from_secret(&server_app_secret, cipher_suite),
        })
    }

    pub async fn write_app_data(&mut self, data: &[u8]) -> Result<(), String> {
        for chunk in data.chunks(16384) {
            let rec = self.client_keys.encrypt_record(0x17, chunk)?;
            self.tcp
                .write_all(&rec)
                .await
                .map_err(|e| format!("Reality write error: {}", e))?;
        }
        Ok(())
    }

    pub async fn read_app_data(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let (hdr, body) = match read_tls_record(&mut self.tcp).await {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };
            if hdr[0] == 0x14 {
                continue;
            }
            if hdr[0] != 0x17 {
                return Ok(None);
            }
            let (inner_type, pt) = self.server_keys.decrypt_record(&hdr, &body)?;
            match inner_type {
                0x17 => return Ok(Some(pt)),
                0x16 => continue, // NewSessionTicket
                0x15 => return Ok(None), // CloseNotify / Alert
                _ => continue,
            }
        }
    }
}
