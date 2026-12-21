use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use hkdf::Hkdf;
use sha2::Sha256;
use std::io;
use zeroize::Zeroizing;

type Result<T> = io::Result<T>;
pub const MAX_ENVELOPE: usize = 216;
const HEADER: usize = 56;
const ENTRY: usize = 80;
const MAGIC: &[u8; 8] = b"RFS2KEY!";
const AUTH_ERROR: &str = "Authentication failed: wrong password or damaged key material";

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn random(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|_| io::Error::other("OS random generator failed"))
}

// No formatting, duplication or serialization of plaintext keys.
pub struct SecretKey(KeyBuffer);

enum KeyBuffer {
    Heap(Box<Zeroizing<[u8; 32]>>),
    Page(crate::secure_memory::SecretPage),
}

impl std::ops::Deref for KeyBuffer {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Heap(bytes) => bytes,
            Self::Page(page) => page[..].try_into().expect("32-byte key"),
        }
    }
}

impl std::ops::DerefMut for KeyBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Heap(bytes) => bytes,
            Self::Page(page) => (&mut page[..]).try_into().expect("32-byte key"),
        }
    }
}

impl SecretKey {
    fn empty() -> Result<Self> {
        Ok(Self(if crate::secure_memory::enabled() {
            KeyBuffer::Page(crate::secure_memory::SecretPage::new(32)?)
        } else {
            KeyBuffer::Heap(Box::new(Zeroizing::new([0; 32])))
        }))
    }

    pub fn generate() -> Result<Self> {
        let mut key = Self::empty()?;
        random(&mut key.0[..])?;
        Ok(key)
    }

    pub fn matches(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.0.ct_eq(&*other.0))
    }

    pub(crate) fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }

    fn derive(&self, salt: &[u8], info: &[u8]) -> Result<Self> {
        let mut out = Self::empty()?;
        Hkdf::<Sha256>::new(Some(salt), &self.0[..])
            .expand(info, &mut out.0[..])
            .map_err(|_| invalid("Invalid HKDF output length"))?;
        Ok(out)
    }

    fn seal(
        &self,
        nonce: &[u8; 24],
        aad: &[u8],
        plaintext: &Self,
        output: &mut [u8],
    ) -> Result<()> {
        let mut work = Zeroizing::new(*plaintext.0);
        let tag = self
            .cipher()
            .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, &mut work[..])
            .map_err(|_| invalid("Key encryption failed"))?;
        output[..32].copy_from_slice(&work[..]);
        output[32..].copy_from_slice(&tag);
        Ok(())
    }

    fn unseal(&self, nonce: &[u8], aad: &[u8], input: &[u8]) -> Result<Self> {
        let mut key = Self::empty()?;
        key.0.copy_from_slice(&input[..32]);
        self.cipher()
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                aad,
                &mut key.0[..],
                Tag::from_slice(&input[32..]),
            )
            .map_err(|_| invalid(AUTH_ERROR))?;
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl Profile {
    pub const STANDARD: Self = Self {
        memory_kib: 65536,
        passes: 3,
        lanes: 4,
    };
    pub const STRONG: Self = Self {
        memory_kib: 131072,
        ..Self::STANDARD
    };
    pub const HARDENED: Self = Self {
        memory_kib: 262144,
        ..Self::STANDARD
    };

    pub const DEFAULT_ENVELOPE: Self = Self::HARDENED;

    pub fn new(memory_kib: u32, passes: u32, lanes: u32) -> Result<Self> {
        if !(65536..=262144).contains(&memory_kib)
            || !(2..=6).contains(&passes)
            || !(1..=4).contains(&lanes)
            || !memory_kib.is_multiple_of(4 * lanes)
            || memory_kib < 8 * lanes
        {
            return Err(invalid("Argon2id parameters outside the rfs.key v1 limits"));
        }
        Ok(Self {
            memory_kib,
            passes,
            lanes,
        })
    }

    pub fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    pub fn derive(self, password: &[u8], salt: &[u8; 16]) -> Result<SecretKey> {
        if password.is_empty() || password.len() > 1024 || std::str::from_utf8(password).is_err() {
            return Err(invalid("Expected a UTF-8 master password of 1–1024 bytes"));
        }
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| invalid("Invalid Argon2id parameters"))?;
        let count = params.block_count();
        let mut blocks = Zeroizing::new(Vec::new());
        blocks
            .try_reserve_exact(count)
            .map_err(|_| io::Error::other("Argon2id allocation failed"))?;
        blocks.resize(count, Block::default());
        let mut key = SecretKey::empty()?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password, salt, &mut key.0[..], &mut blocks[..])
            .map_err(|_| invalid("Argon2id derivation failed"))?;
        Ok(key)
    }
}

pub struct Keyring {
    pub installation: [u8; 16],
    pub profile: Profile,
    entries: Vec<(u64, SecretKey)>,
}

impl Keyring {
    pub fn fresh(profile: Profile) -> Result<Self> {
        let mut installation = [0; 16];
        random(&mut installation)?;
        Ok(Self {
            installation,
            profile,
            entries: vec![(1, SecretKey::generate()?)],
        })
    }

    pub fn generations(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|entry| entry.0)
    }

    pub fn key(&self, generation: u64) -> Result<&SecretKey> {
        self.entries
            .iter()
            .find(|entry| entry.0 == generation)
            .map(|entry| &entry.1)
            .ok_or_else(|| invalid("Active generation missing from rfs.key"))
    }

    pub fn add_generation(&mut self) -> Result<u64> {
        if self.entries.len() != 1 {
            return Err(invalid("Rotation already pending"));
        }
        let next = self.entries[0]
            .0
            .checked_add(1)
            .ok_or_else(|| invalid("Generation exhausted"))?;
        self.entries.push((next, SecretKey::generate()?));
        Ok(next)
    }

    pub fn into_single_key(mut self) -> Result<SecretKey> {
        if self.entries.len() != 1 {
            return Err(invalid("Finish pending key rotation before unlocking"));
        }
        Ok(self.entries.pop().unwrap().1)
    }

    pub fn retain_generation(&mut self, generation: u64) -> Result<()> {
        self.key(generation)?;
        self.entries.retain(|entry| entry.0 == generation);
        Ok(())
    }

    pub fn encode(&self, password: &[u8]) -> Result<Vec<u8>> {
        let mut salt = [0; 16];
        random(&mut salt)?;
        let kek = self.profile.derive(password, &salt)?;
        let mut bytes = Vec::with_capacity(HEADER + ENTRY * self.entries.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&[1, 1, 1, self.entries.len() as u8]);
        for value in [
            self.profile.memory_kib,
            self.profile.passes,
            self.profile.lanes,
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&self.installation);
        let mut first_nonce = None;
        for (generation, key) in &self.entries {
            let mut entry = [0; ENTRY];
            entry[..8].copy_from_slice(&generation.to_le_bytes());
            let mut nonce = [0; 24];
            random(&mut nonce)?;
            if first_nonce == Some(nonce) {
                return Err(invalid("OS RNG produced a repeated nonce"));
            }
            first_nonce = Some(nonce);
            entry[8..32].copy_from_slice(&nonce);
            let aad = [
                b"rfs2/key-envelope/v1".as_slice(),
                &bytes[..HEADER],
                &entry[..8],
            ]
            .concat();
            kek.seal(&nonce, &aad, key, &mut entry[32..])?;
            bytes.extend_from_slice(&entry);
        }
        Ok(bytes)
    }

    pub fn inspect(bytes: &[u8]) -> Result<(Profile, [u8; 16], std::ops::RangeInclusive<u64>)> {
        if !matches!(bytes.len(), 136 | MAX_ENVELOPE)
            || &bytes[..8] != MAGIC
            || bytes[8..11] != [1, 1, 1]
            || bytes[11] as usize != (bytes.len() - HEADER) / ENTRY
        {
            return Err(invalid("Invalid rfs.key v1 header or length"));
        }
        let read_u32 = |start| u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
        let profile = Profile::new(read_u32(12), read_u32(16), read_u32(20))?;
        let generation = |entry: &[u8]| u64::from_le_bytes(entry[..8].try_into().unwrap());
        let first = generation(&bytes[HEADER..]);
        if first == 0
            || (bytes.len() == MAX_ENVELOPE
                && (first.checked_add(1) != Some(generation(&bytes[HEADER + ENTRY..]))
                    || bytes[HEADER + 8..HEADER + 32]
                        == bytes[HEADER + ENTRY + 8..HEADER + ENTRY + 32]))
        {
            return Err(invalid("Invalid key generations or duplicate nonce"));
        }
        let installation = bytes[40..56].try_into().unwrap();
        let last = generation(&bytes[bytes.len() - ENTRY..]);
        Ok((profile, installation, first..=last))
    }

    pub fn open(bytes: &[u8], password: &[u8]) -> Result<Self> {
        let (profile, installation, _) = Self::inspect(bytes)?;
        let kek = profile.derive(password, bytes[24..40].try_into().unwrap())?;
        let mut entries = Vec::new();
        for entry in bytes[HEADER..].as_chunks::<ENTRY>().0 {
            let aad = [
                b"rfs2/key-envelope/v1".as_slice(),
                &bytes[..HEADER],
                &entry[..8],
            ]
            .concat();
            entries.push((
                u64::from_le_bytes(entry[..8].try_into().unwrap()),
                kek.unseal(&entry[8..32], &aad, &entry[32..])?,
            ));
        }
        Ok(Self {
            installation,
            profile,
            entries,
        })
    }

    pub fn same_keys(&self, other: &Self) -> bool {
        self.installation == other.installation
            && self.profile == other.profile
            && self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .zip(&other.entries)
                .all(|((ag, a), (bg, b))| ag == bg && a.matches(b))
    }
}

fn user_material(installation: &[u8; 16], owner: &[u8; 16], generation: u64) -> (Vec<u8>, Vec<u8>) {
    let generation = generation.to_le_bytes();
    let info = [b"rfs2/user-wrap/v1".as_slice(), &generation].concat();
    let aad = [
        b"rfs2/user-envelope/v1".as_slice(),
        installation,
        owner,
        &[1],
        &generation,
    ]
    .concat();
    (info, aad)
}

pub fn wrap_user(
    ring: &Keyring,
    generation: u64,
    owner: &[u8; 16],
    key: &SecretKey,
) -> Result<[u8; 81]> {
    wrap_user_active(
        ring.key(generation)?,
        &ring.installation,
        generation,
        owner,
        key,
    )
}

pub fn wrap_user_active(
    root: &SecretKey,
    installation: &[u8; 16],
    generation: u64,
    owner: &[u8; 16],
    key: &SecretKey,
) -> Result<[u8; 81]> {
    let (info, aad) = user_material(installation, owner, generation);
    let mut out = [0; 81];
    let mut nonce = [0; 24];
    random(&mut nonce)?;
    out[0] = 1;
    out[1..9].copy_from_slice(&generation.to_le_bytes());
    out[9..33].copy_from_slice(&nonce);
    root.derive(installation, &info)?
        .seal(&nonce, &aad, key, &mut out[33..])?;
    Ok(out)
}

pub fn unwrap_user(
    ring: &Keyring,
    generation: u64,
    owner: &[u8; 16],
    encoded: &[u8],
) -> Result<SecretKey> {
    open_user(
        ring.key(generation)?,
        &ring.installation,
        generation,
        owner,
        encoded,
    )
}

pub fn open_user(
    root: &SecretKey,
    installation: &[u8; 16],
    generation: u64,
    owner: &[u8; 16],
    encoded: &[u8],
) -> Result<SecretKey> {
    if encoded.len() != 81 || encoded[0] != 1 || encoded[1..9] != generation.to_le_bytes() {
        return Err(invalid("Invalid user key envelope or generation"));
    }
    let (info, aad) = user_material(installation, owner, generation);
    root.derive(installation, &info)?
        .unseal(&encoded[9..33], &aad, &encoded[33..])
}

pub fn file_key(
    user: &SecretKey,
    installation: &[u8; 16],
    owner: &[u8; 16],
    file: &[u8; 16],
    revision: &[u8; 32],
) -> Result<SecretKey> {
    let info = [b"rfs2/file-key/v1".as_slice(), installation, owner, file].concat();
    user.derive(revision, &info)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"synthetic password A";
    const NEW: &[u8] = b"synthetic password B";

    #[test]
    fn default_envelope_profile_is_hardened_and_old_profiles_remain_valid() {
        assert_eq!(
            Profile::DEFAULT_ENVELOPE,
            Profile::new(262144, 3, 4).unwrap()
        );
        assert_eq!(Profile::STANDARD, Profile::new(65536, 3, 4).unwrap());
        assert_eq!(Profile::STRONG, Profile::new(131072, 3, 4).unwrap());
    }

    #[test]
    fn hkdf_rfc5869_case_one() {
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        let mut out = [0; 42];
        Hkdf::<Sha256>::new(Some(&salt), &[0x0b; 22])
            .expand(&info, &mut out)
            .unwrap();
        assert_eq!(
            hex::encode(out),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn argon2id_rfc9106_vector() {
        use argon2::AssociatedData;
        // RFC 9106 uses an additional secret and associated data.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let kdf =
            Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0; 32];
        kdf.hash_password_into(&[1; 32], &[2; 16], &mut out)
            .unwrap();
        assert_eq!(
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn envelope_formats_reject_damage_and_rewrap_same_keys() {
        let mut ring = Keyring::fresh(Profile::STANDARD).unwrap();
        let one = ring.encode(PASS).unwrap();
        assert_eq!(one.len(), 136);
        assert!(ring.same_keys(&Keyring::open(&one, PASS).unwrap()));
        assert!(Keyring::open(&one, NEW).is_err());
        assert!(Keyring::open(&one[..135], PASS).is_err());
        assert!(Keyring::open(&[one.as_slice(), &[0]].concat(), PASS).is_err());
        for index in [0, 8, 9, 10, 11, 12, 16, 20, 40, 88, 135] {
            let mut corrupt = one.clone();
            corrupt[index] ^= 0xff;
            assert!(Keyring::open(&corrupt, PASS).is_err(), "offset {index}");
        }
        assert!(Profile::new(u32::MAX, 3, 4).is_err());
        assert!(Profile::new(65537, 3, 4).is_err());
        assert!(Profile::new(65536, 1, 4).is_err());
        assert!(Profile::new(65536, 3, 0).is_err());
        ring.add_generation().unwrap();
        let two = ring.encode(PASS).unwrap();
        assert_eq!(two.len(), 216);
        assert!(ring.same_keys(&Keyring::open(&two, PASS).unwrap()));
        let mut swapped = two.clone();
        swapped[56..136].copy_from_slice(&two[136..]);
        swapped[136..].copy_from_slice(&two[56..136]);
        assert!(Keyring::open(&swapped, PASS).is_err());
        let rewritten = ring.encode(NEW).unwrap();
        assert_ne!(two[24..40], rewritten[24..40]);
        assert_ne!(two[64..88], rewritten[64..88]);
        assert!(Keyring::open(&rewritten, PASS).is_err());
        assert!(ring.same_keys(&Keyring::open(&rewritten, NEW).unwrap()));
        assert!(!format!("{}", Keyring::open(&one, NEW).err().unwrap()).contains("synthetic"));
    }

    #[test]
    fn user_and_file_contexts_are_separated() {
        let mut ring = Keyring::fresh(Profile::STANDARD).unwrap();
        let gen2 = ring.add_generation().unwrap();
        let owner = [5; 16];
        let original = SecretKey::generate().unwrap();
        let wrapped = wrap_user(&ring, 1, &owner, &original).unwrap();
        assert!(unwrap_user(&ring, 1, &[6; 16], &wrapped).is_err());
        assert!(unwrap_user(&ring, gen2, &owner, &wrapped).is_err());
        let key = unwrap_user(&ring, 1, &owner, &wrapped).unwrap();
        let next = wrap_user(&ring, gen2, &owner, &key).unwrap();
        let recovered = unwrap_user(&ring, gen2, &owner, &next).unwrap();
        assert!(*original.0 == *recovered.0);
        let a = file_key(&key, &ring.installation, &owner, &[2; 16], &[7; 32]).unwrap();
        let b = file_key(&key, &ring.installation, &owner, &[2; 16], &[8; 32]).unwrap();
        assert!(*a.0 != *b.0);
    }
}
