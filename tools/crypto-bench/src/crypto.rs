use aes_gcm::aead::{AeadInOut, KeyInit as _};
use chacha20poly1305::aead::AeadInPlace;

pub const AAD: &[u8; 32] = b"RFS benchmark synthetic metadata";
pub const TAG_BYTES: usize = 16;

#[derive(Clone, Copy)]
pub enum Algorithm {
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl Algorithm {
    pub const ALL: [Self; 3] = [
        Self::Aes256Gcm,
        Self::ChaCha20Poly1305,
        Self::XChaCha20Poly1305,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }
}

pub enum Cipher {
    Aes(Box<aes_gcm::Aes256Gcm>),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
    XChaCha(chacha20poly1305::XChaCha20Poly1305),
}

impl Cipher {
    pub fn new(algorithm: Algorithm, key: &[u8; 32]) -> Self {
        match algorithm {
            Algorithm::Aes256Gcm => Self::Aes(Box::new(aes_gcm::Aes256Gcm::new(key.into()))),
            Algorithm::ChaCha20Poly1305 => Self::ChaCha(
                <chacha20poly1305::ChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(key.into()),
            ),
            Algorithm::XChaCha20Poly1305 => Self::XChaCha(
                <chacha20poly1305::XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(key.into()),
            ),
        }
    }

    pub fn encrypt(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_BYTES], &'static str> {
        match self {
            Self::Aes(cipher) => cipher
                .encrypt_inout_detached(
                    &aes_gcm::Nonce::try_from(&nonce[..12]).expect("96-bit nonce"),
                    aad,
                    buf.into(),
                )
                .map(Into::into)
                .map_err(|_| "AES-GCM encryption failed"),
            Self::ChaCha(cipher) => cipher
                .encrypt_in_place_detached((&nonce[..12]).into(), aad, buf)
                .map(Into::into)
                .map_err(|_| "ChaCha20-Poly1305 encryption failed"),
            Self::XChaCha(cipher) => cipher
                .encrypt_in_place_detached(nonce.into(), aad, buf)
                .map(Into::into)
                .map_err(|_| "XChaCha20-Poly1305 encryption failed"),
        }
    }

    pub fn decrypt(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_BYTES],
    ) -> Result<(), &'static str> {
        match self {
            Self::Aes(cipher) => cipher
                .decrypt_inout_detached(
                    &aes_gcm::Nonce::try_from(&nonce[..12]).expect("96-bit nonce"),
                    aad,
                    buf.into(),
                    &(*tag).into(),
                )
                .map_err(|_| "AES-GCM authentication failed"),
            Self::ChaCha(cipher) => cipher
                .decrypt_in_place_detached((&nonce[..12]).into(), aad, buf, tag.into())
                .map_err(|_| "ChaCha20-Poly1305 authentication failed"),
            Self::XChaCha(cipher) => cipher
                .decrypt_in_place_detached(nonce.into(), aad, buf, tag.into())
                .map_err(|_| "XChaCha20-Poly1305 authentication failed"),
        }
    }
}

pub fn validate(algorithm: Algorithm, key: &[u8; 32]) -> Result<(), String> {
    let cipher = Cipher::new(algorithm, key);
    let mut wrong_key = *key;
    wrong_key[0] ^= 1;
    let other = Cipher::new(algorithm, &wrong_key);
    let nonce = [3; 24];
    let input = *b"synthetic plaintext";
    let mut ciphertext = input;
    let tag = cipher.encrypt(&nonce, AAD, &mut ciphertext)?;
    let mut clear = ciphertext;
    cipher.decrypt(&nonce, AAD, &mut clear, &tag)?;
    if clear != input {
        return Err(format!("{}: plaintext mismatch", algorithm.name()));
    }
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 1;
    let mut wrong_ciphertext = ciphertext;
    wrong_ciphertext[0] ^= 1;
    let mut wrong_tag = tag;
    wrong_tag[0] ^= 1;
    let mut wrong_aad = *AAD;
    wrong_aad[0] ^= 1;
    for (name, key, nonce, aad, mut buf, tag) in [
        ("key", &other, &nonce, AAD, ciphertext, &tag),
        ("nonce", &cipher, &wrong_nonce, AAD, ciphertext, &tag),
        ("ciphertext", &cipher, &nonce, AAD, wrong_ciphertext, &tag),
        ("tag", &cipher, &nonce, AAD, ciphertext, &wrong_tag),
        ("AAD", &cipher, &nonce, &wrong_aad, ciphertext, &tag),
    ] {
        if key.decrypt(nonce, aad, &mut buf, tag).is_ok() {
            return Err(format!("{}: accepted modified {name}", algorithm.name()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_algorithms_authenticate() {
        for algorithm in Algorithm::ALL {
            validate(algorithm, &[1; 32]).unwrap();
        }
    }
}
