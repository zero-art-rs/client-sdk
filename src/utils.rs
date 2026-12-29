use aes_gcm::{
    Aes256Gcm, Key, KeyInit,
    aead::{Aead, Nonce, Payload},
};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use cortado::{self, CortadoAffine, Fr as ScalarField};
use hkdf::Hkdf;
use sha3::Sha3_256;
use zrt_crypto::x3dh::{x3dh_a, x3dh_b};

use crate::{
    errors::{Error, Result},
    types::StageKey,
};

/// AES-256-GCM key and nonce from the stage key; `info` separates frames under one stage key.
fn cipher_for(stage_key: &StageKey, info: &[u8]) -> Result<(Aes256Gcm, [u8; 12])> {
    let h = Hkdf::<Sha3_256>::new(Some(b"encryption-key-derivation"), stage_key);

    // AES 256 key size - 32 bytes, nonce - 12 bytes
    let mut okm = [0u8; 32 + 12];
    h.expand(info, &mut okm).map_err(|_| Error::InvalidInput)?;

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&okm[32..]);
    Ok((Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&okm[..32])), nonce))
}

/// Frames carrying a nonce of this length use it to derive their own key and GCM nonce.
const FRAME_NONCE_LEN: usize = 16;

fn frame_info(frame_nonce: &[u8]) -> &[u8] {
    if frame_nonce.len() == FRAME_NONCE_LEN { frame_nonce } else { &[] }
}

/// Legacy encryption: key and GCM nonce come from the stage key alone, so it is safe only for a
/// key used once (invites). Frames use [`encrypt_with_nonce`].
pub fn encrypt(stage_key: &StageKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher_for(stage_key, &[])?;
    cipher
        .encrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::AesEncryptionError)
}

/// Inverse of [`encrypt`].
pub fn decrypt(stage_key: &StageKey, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher_for(stage_key, &[])?;
    cipher
        .decrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| Error::AesDecryptionError)
}

/// Frame payload encryption: a 16-byte frame nonce enters the key derivation, so frames under
/// one stage key never share a GCM key and nonce. Other nonce lengths fall back to [`encrypt`].
pub fn encrypt_with_nonce(
    stage_key: &StageKey,
    frame_nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher_for(stage_key, frame_info(frame_nonce))?;
    cipher
        .encrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::AesEncryptionError)
}

/// Inverse of [`encrypt_with_nonce`]; frames with an 8-byte (pre-0.3.1) nonce decrypt as legacy.
pub fn decrypt_with_nonce(
    stage_key: &StageKey,
    frame_nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let (cipher, nonce) = cipher_for(stage_key, frame_info(frame_nonce))?;
    cipher
        .decrypt(Nonce::<Aes256Gcm>::from_slice(&nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| Error::AesDecryptionError)
}

pub fn compute_leaf_secret_a(
    ika: ScalarField,
    eka: ScalarField,
    ikb: CortadoAffine,
    ekb: CortadoAffine,
) -> Result<ScalarField> {
    Ok(ScalarField::from_le_bytes_mod_order(
        &x3dh_a::<CortadoAffine>(ika, eka, ikb, ekb).map_err(|_| Error::InvalidInput)?,
    ))
}

pub fn compute_leaf_secret_b(
    ika: ScalarField,
    eka: ScalarField,
    ikb: CortadoAffine,
    ekb: CortadoAffine,
) -> Result<ScalarField> {
    Ok(ScalarField::from_le_bytes_mod_order(
        &x3dh_b::<CortadoAffine>(ika, eka, ikb, ekb).map_err(|_| Error::InvalidInput)?,
    ))
}

pub fn serialize<T: CanonicalSerialize>(value: T) -> Result<Vec<u8>> {
    let mut value_bytes = Vec::new();
    value.serialize_compressed(&mut value_bytes)?;
    Ok(value_bytes)
}

pub fn deserialize<T: CanonicalDeserialize>(value_bytes: &[u8]) -> Result<T> {
    Ok(T::deserialize_compressed(value_bytes)?)
}

pub fn hkdf(salt: Option<&[u8]>, ikm: &[u8]) -> Result<[u8; 32]> {
    let h = Hkdf::<Sha3_256>::new(salt, ikm);
    let mut okm = [0u8; 32];
    h.expand(&[], &mut okm)?;
    Ok(okm)
}

#[allow(clippy::useless_vec)]
pub fn derive_stage_key(stage_key: &[u8; 32], tree_key: ScalarField) -> Result<[u8; 32]> {
    // Derive stage key: stk(i+1) = HKDF( "stage-key-derivation", stk(i) || tk(i+1) )
    let stk = hkdf(
        Some(b"stage-key-derivation"),
        &vec![&stage_key[..], &serialize(tree_key)?].concat(),
    )?;
    Ok(stk)
}

#[allow(clippy::useless_vec)]
pub fn derive_leaf_key(stage_key: &[u8; 32], leaf_key: ScalarField) -> Result<ScalarField> {
    // Derive leaf secret: leaf_key(i+1) = HKDF( "leaf-key-derivation", stk(i) || leaf_key(i) )
    Ok(ScalarField::from_le_bytes_mod_order(&hkdf(
        Some(b"leaf-key-derivation"),
        &vec![&stage_key[..], &serialize(leaf_key)?].concat(),
    )?))
}

pub fn derive_invite_key(leaf_key: ScalarField) -> Result<[u8; 32]> {
    hkdf(Some(b"invite-key-derivation"), &serialize(leaf_key)?)
}

pub fn derive_encryption_key(stage_key: &StageKey) -> Result<StageKey> {
    hkdf(Some(b"encryption-key-derivation"), stage_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contexts::group::Nonce;

    #[test]
    fn frame_nonces_separate_ciphertexts() {
        let k = [7u8; 32];
        let (n1, n2) = ([1u8; 16], [2u8; 16]);
        let c1 = encrypt_with_nonce(&k, &n1, b"same", b"ad").unwrap();
        assert_ne!(c1, encrypt_with_nonce(&k, &n2, b"same", b"ad").unwrap());
        assert_eq!(decrypt_with_nonce(&k, &n1, &c1, b"ad").unwrap(), b"same");
        assert!(decrypt_with_nonce(&k, &n2, &c1, b"ad").is_err());
    }

    #[test]
    fn legacy_frames_still_decrypt() {
        let k = [7u8; 32];
        let legacy = encrypt(&k, b"old", b"ad").unwrap();
        assert_eq!(decrypt_with_nonce(&k, &[0u8; 8], &legacy, b"ad").unwrap(), b"old");
        // the init frame carries the owner's identity key in its nonce field
        assert_eq!(decrypt_with_nonce(&k, &[3u8; 33], &legacy, b"ad").unwrap(), b"old");
    }

    #[test]
    fn nonce_advance_is_16_bytes_and_unique() {
        let mut n = Nonce::new(5);
        let (a, b) = (n.advance(), n.advance());
        assert_eq!((a.len(), b.len()), (16, 16));
        assert_eq!(&a[..8], &5u64.to_le_bytes());
        assert_eq!(&b[..8], &6u64.to_le_bytes());
        assert_ne!(a[8..], b[8..]);
        assert_eq!(n.value(), 7);
    }
}
