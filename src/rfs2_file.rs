//! Streaming RFS2 v1. The caller supplies identity and size from trusted metadata.
use crate::rfs2_keys::{SecretKey, file_key};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::{Zeroize, Zeroizing};

pub const BLOCK: usize = 1_048_576;
const HEADER: u64 = 96;
const FOOTER: u64 = 32;
const TAG: u64 = 16;
const HEADER_COUNTER: u64 = u64::MAX;
const FOOTER_COUNTER: u64 = u64::MAX - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub installation: [u8; 16],
    pub file: [u8; 16],
    pub owner: [u8; 16],
    pub revision: [u8; 32],
}

fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

impl Identity {
    fn header(self) -> [u8; 80] {
        let mut header = [0; 80];
        header[..6].copy_from_slice(b"RFS2\x01\x01");
        header[8..12].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        header[12..28].copy_from_slice(&self.file);
        header[28..44].copy_from_slice(&self.owner);
        header[44..76].copy_from_slice(&self.revision);
        header
    }
}

struct Context {
    identity: Identity,
    header: [u8; 80],
    cipher: XChaCha20Poly1305,
}

impl Context {
    fn new(identity: Identity, user: &SecretKey) -> io::Result<Self> {
        let key = file_key(
            user,
            &identity.installation,
            &identity.owner,
            &identity.file,
            &identity.revision,
        )?;
        Ok(Self {
            identity,
            header: identity.header(),
            cipher: key.cipher(),
        })
    }

    fn aad(&self, domain: &[u8], suffix: &[u8]) -> AData {
        let mut bytes = [0; 128];
        let mut len = 0;
        for part in [
            domain,
            self.identity.installation.as_slice(),
            self.header.as_slice(),
            suffix,
        ] {
            bytes[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        AData { bytes, len }
    }

    fn block_aad(&self, index: u64, length: usize) -> AData {
        let mut suffix = [0; 12];
        suffix[..8].copy_from_slice(&index.to_le_bytes());
        suffix[8..].copy_from_slice(&(length as u32).to_le_bytes());
        self.aad(b"rfs2/block/v1", &suffix)
    }

    fn seal(&self, counter: u64, aad: AData, bytes: &mut [u8]) -> io::Result<[u8; 16]> {
        self.cipher
            .encrypt_in_place_detached(&nonce(counter), &aad.bytes[..aad.len], bytes)
            .map(Into::into)
            .map_err(|_| bad("RFS2 encryption failed"))
    }

    fn open(&self, counter: u64, aad: AData, bytes: &mut [u8], tag: &[u8; 16]) -> io::Result<()> {
        self.cipher
            .decrypt_in_place_detached(
                &nonce(counter),
                &aad.bytes[..aad.len],
                bytes,
                Tag::from_slice(tag),
            )
            .map_err(|_| bad("RFS2 authentication failed"))
    }
}

struct AData {
    bytes: [u8; 128],
    len: usize,
}

fn nonce(counter: u64) -> XNonce {
    let mut bytes = [0; 24];
    bytes[16..].copy_from_slice(&counter.to_le_bytes());
    bytes.into()
}

fn blocks(size: u64) -> u64 {
    size.div_ceil(BLOCK as u64)
}

pub fn encoded_len(size: u64) -> io::Result<u64> {
    let bytes = size
        .checked_add(HEADER + FOOTER)
        .and_then(|n| n.checked_add(TAG * blocks(size)))
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or_else(|| bad("RFS2 file size exceeds supported offset range"))?;
    Ok(bytes)
}

pub struct Writer<W> {
    output: W,
    context: Context,
    buffer: Zeroizing<Vec<u8>>,
    size: u64,
    index: u64,
    failed: bool,
}

impl<W: Write> Writer<W> {
    /// The revision must be reserved and used for this writer only.
    pub fn new(mut output: W, identity: Identity, user: &SecretKey) -> io::Result<Self> {
        let context = Context::new(identity, user)?;
        let tag = context.seal(HEADER_COUNTER, context.aad(b"rfs2/header/v1", &[]), &mut [])?;
        output.write_all(&context.header)?;
        output.write_all(&tag)?;
        Ok(Self {
            output,
            context,
            buffer: Zeroizing::new(Vec::with_capacity(BLOCK)),
            size: 0,
            index: 0,
            failed: false,
        })
    }

    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(bad("RFS2 writer is unusable after failure"));
        }
        self.failed = true;
        self.size = self
            .size
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| bad("RFS2 size overflow"))?;
        encoded_len(self.size)?;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let len = remaining.len().min(BLOCK - self.buffer.len());
            self.buffer.extend_from_slice(&remaining[..len]);
            remaining = &remaining[len..];
            if self.buffer.len() == BLOCK {
                self.flush_block()?;
            }
        }
        self.failed = false;
        Ok(())
    }

    fn flush_block(&mut self) -> io::Result<()> {
        let tag = self.context.seal(
            self.index,
            self.context.block_aad(self.index, self.buffer.len()),
            &mut self.buffer,
        )?;
        self.output.write_all(&self.buffer)?;
        self.output.write_all(&tag)?;
        self.buffer.clear();
        self.index += 1;
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<(W, u64)> {
        if self.failed {
            return Err(bad("Cannot finish a failed RFS2 writer"));
        }
        if !self.buffer.is_empty() {
            self.flush_block()?;
        }
        let mut footer = [0; 16];
        footer[..8].copy_from_slice(&self.index.to_le_bytes());
        footer[8..].copy_from_slice(&self.size.to_le_bytes());
        let tag = self.context.seal(
            FOOTER_COUNTER,
            self.context.aad(b"rfs2/footer/v1", &footer),
            &mut [],
        )?;
        self.output.write_all(&footer)?;
        self.output.write_all(&tag)?;
        self.output.flush()?;
        Ok((self.output, self.size))
    }
}

// A journaled upload can stop anywhere while writing the header. Check every
// available identity byte before treating the partial as owned by that journal.
pub fn check_partial(mut input: impl Read, identity: Identity) -> io::Result<()> {
    let mut prefix = [0; 80];
    let mut length = 0;
    while length < prefix.len() {
        match input.read(&mut prefix[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if prefix[..length] != identity.header()[..length] {
        return Err(bad("RFS2 partial header does not match file identity"));
    }
    Ok(())
}

pub fn check_structure(
    mut input: impl Read + Seek,
    identity: Identity,
    size: Option<u64>,
) -> io::Result<u64> {
    let (physical, _, footer) = read_boundaries(&mut input, identity, size)?;
    check_extent(physical, &footer, size)
}

fn read_boundaries(
    input: &mut (impl Read + Seek),
    identity: Identity,
    size: Option<u64>,
) -> io::Result<(u64, [u8; HEADER as usize], [u8; FOOTER as usize])> {
    let physical = input.seek(SeekFrom::End(0))?;
    if physical < HEADER + FOOTER
        || size
            .map(encoded_len)
            .transpose()?
            .is_some_and(|n| n != physical)
    {
        return Err(bad("RFS2 physical size mismatch"));
    }
    input.seek(SeekFrom::Start(0))?;
    let mut header = [0; HEADER as usize];
    input.read_exact(&mut header)?;
    if header[..80] != identity.header() {
        return Err(bad("RFS2 invalid header format, version or file identity"));
    }
    input.seek(SeekFrom::Start(physical - FOOTER))?;
    let mut footer = [0; FOOTER as usize];
    input.read_exact(&mut footer)?;
    Ok((physical, header, footer))
}

fn check_extent(
    physical: u64,
    footer: &[u8; FOOTER as usize],
    size: Option<u64>,
) -> io::Result<u64> {
    let declared_size = u64::from_le_bytes(footer[8..16].try_into().unwrap());
    if size.is_some_and(|size| size != declared_size)
        || footer[..8] != blocks(declared_size).to_le_bytes()
    {
        return Err(bad("RFS2 footer counts do not match extent"));
    }
    if encoded_len(declared_size)? != physical {
        return Err(bad("RFS2 physical size mismatch"));
    }
    Ok(declared_size)
}

pub struct Reader<R> {
    input: R,
    context: Context,
    size: u64,
}

impl<R: Read + Seek> Reader<R> {
    pub fn open(mut input: R, identity: Identity, size: u64, user: &SecretKey) -> io::Result<Self> {
        let (physical, header, footer) = read_boundaries(&mut input, identity, Some(size))?;
        let context = Context::new(identity, user)?;
        context
            .open(
                HEADER_COUNTER,
                context.aad(b"rfs2/header/v1", &[]),
                &mut [],
                header[80..].try_into().unwrap(),
            )
            .map_err(|_| bad("RFS2 header tag failed"))?;
        context
            .open(
                FOOTER_COUNTER,
                context.aad(b"rfs2/footer/v1", &footer[..16]),
                &mut [],
                footer[16..].try_into().unwrap(),
            )
            .map_err(|_| bad("RFS2 footer tag failed"))?;
        check_extent(physical, &footer, Some(size))?;
        Ok(Self {
            input,
            context,
            size,
        })
    }

    pub fn read_block(&mut self, index: u64, buffer: &mut Zeroizing<Vec<u8>>) -> io::Result<()> {
        if index >= blocks(self.size) {
            return Err(bad("RFS2 block outside extent"));
        }
        let offset = index
            .checked_mul(BLOCK as u64 + TAG)
            .and_then(|n| n.checked_add(HEADER))
            .ok_or_else(|| bad("RFS2 block offset overflow"))?;
        let length = (self.size - index * BLOCK as u64).min(BLOCK as u64) as usize;
        let result = (|| {
            self.input.seek(SeekFrom::Start(offset))?;
            buffer.resize(length, 0);
            self.input.read_exact(buffer)?;
            let mut tag = [0; 16];
            self.input.read_exact(&mut tag)?;
            self.context
                .open(index, self.context.block_aad(index, length), buffer, &tag)
        })();
        result.map_err(|error| {
            buffer.zeroize();
            io::Error::new(
                error.kind(),
                format!("RFS2 block {index}, offset {offset}: {error}"),
            )
        })
    }
}

#[cfg(test)]
mod tests;
