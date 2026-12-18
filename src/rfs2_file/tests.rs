use super::*;
use std::io::Cursor;

fn identity() -> Identity {
    Identity {
        installation: [1; 16],
        file: [2; 16],
        owner: [3; 16],
        revision: [4; 32],
    }
}

fn encode(key: &SecretKey, id: Identity, input: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), id, key).unwrap();
    for part in input.chunks(37_111) {
        writer.push(part).unwrap();
    }
    let (bytes, size) = writer.finish().unwrap();
    assert_eq!(size, input.len() as u64);
    assert_eq!(bytes.len() as u64, encoded_len(size).unwrap());
    bytes
}

#[test]
fn round_trip_boundary_sizes() {
    let key = SecretKey::generate().unwrap();
    for (revision, len) in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK + 9]
        .into_iter()
        .enumerate()
    {
        let mut id = identity();
        id.revision[0] = revision as u8;
        let input: Vec<_> = (0..len).map(|n| (n % 251) as u8).collect();
        let bytes = encode(&key, id, &input);
        let mut reader = Reader::open(Cursor::new(&bytes), id, len as u64, &key).unwrap();
        let mut buffer = Zeroizing::new(Vec::new());
        for (index, expected) in input.chunks(BLOCK).enumerate() {
            reader.read_block(index as u64, &mut buffer).unwrap();
            assert_eq!(&buffer[..], expected);
        }
        assert!(reader.read_block(blocks(len as u64), &mut buffer).is_err());
    }
}

#[test]
fn format_rejects_damage_and_wrong_context() {
    let key = SecretKey::generate().unwrap();
    let id = identity();
    let length = 3 * BLOCK;
    let bytes = encode(&key, id, &vec![0x71; length]);
    let opening = |bytes: &[u8]| Reader::open(Cursor::new(bytes.to_vec()), id, length as u64, &key);
    for offset in [0, 8, 12, 28, 44, 76, 80, bytes.len() - 31, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        assert!(opening(&damaged).is_err(), "offset {offset}");
    }
    assert!(opening(&bytes[..bytes.len() - 1]).is_err());
    assert!(opening(&[&bytes[..], &[0]].concat()).is_err());
    assert!(
        Reader::open(
            Cursor::new(&bytes),
            id,
            length as u64,
            &SecretKey::generate().unwrap()
        )
        .is_err()
    );
    for size in [u64::MAX, i64::MAX as u64, i64::MAX as u64 - 127] {
        assert!(encoded_len(size).is_err());
        assert!(Reader::open(Cursor::new(&bytes), id, size, &key).is_err());
    }
    let mut other = id;
    let mut buffer = Zeroizing::new(Vec::new());
    let end = HEADER as usize + BLOCK + TAG as usize;
    let start = HEADER as usize;
    let mut variants = Vec::new();
    for offset in [start, start + BLOCK] {
        let mut corrupted = bytes.clone();
        corrupted[offset] ^= 1;
        variants.push(corrupted);
    }
    let mut reordered = bytes.clone();
    reordered[start..end].copy_from_slice(&bytes[end..end + BLOCK + TAG as usize]);
    variants.push(reordered);
    let mut deleted = bytes.clone();
    deleted.drain(start..end);
    assert!(opening(&deleted).is_err());
    for new_file in [true, false] {
        if new_file {
            other.file[0] ^= 1;
        } else {
            other = id;
            other.revision[0] ^= 1;
        }
        let substituted = encode(&key, other, &vec![0x74; length]);
        let mut copy = bytes.clone();
        copy[start..end].copy_from_slice(&substituted[start..end]);
        variants.push(copy);
    }
    for damaged in variants {
        let mut reader = opening(&damaged).unwrap();
        let error = reader.read_block(0, &mut buffer).unwrap_err().to_string();
        assert!(error.contains("block 0, offset 96"));
        assert!(buffer.is_empty());
    }
}

struct Meter {
    cursor: Cursor<Vec<u8>>,
    count: usize,
}
impl Read for Meter {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.cursor.read(bytes)?;
        self.count += n;
        Ok(n)
    }
}
impl Seek for Meter {
    fn seek(&mut self, offset: SeekFrom) -> io::Result<u64> {
        self.cursor.seek(offset)
    }
}

#[test]
fn seek_reads_only_structure_and_selected_blocks() {
    let key = SecretKey::generate().unwrap();
    let data = vec![42; 8 * BLOCK + 5];
    let mut reader = Reader::open(
        Meter {
            cursor: Cursor::new(encode(&key, identity(), &data)),
            count: 0,
        },
        identity(),
        data.len() as u64,
        &key,
    )
    .unwrap();
    assert_eq!(reader.input.count, 128);
    let mut buffer = Zeroizing::new(Vec::new());
    reader.read_block(7, &mut buffer).unwrap();
    reader.read_block(8, &mut buffer).unwrap();
    assert_eq!(reader.input.count, 128 + BLOCK + 5 + 32);
    assert_eq!(&buffer[..], &[42; 5]);
}

#[test]
fn failed_writer_cannot_retry_a_nonce_or_publish_footer() {
    struct Disk {
        remaining: usize,
    }
    impl Write for Disk {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            let n = self.remaining.min(bytes.len());
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let key = SecretKey::generate().unwrap();
    let mut writer = Writer::new(Disk { remaining: 100 }, identity(), &key).unwrap();
    assert!(writer.push(&vec![0; BLOCK]).is_err());
    assert!(writer.push(&[1]).is_err());
    assert!(writer.finish().is_err());
}
