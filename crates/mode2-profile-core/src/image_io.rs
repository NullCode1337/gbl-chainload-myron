//! File-backed AVB vbmeta blob extraction (raw and Android sparse images).
//!
//! Host-only (`feature = "std"`). Reads only the trailing 64-byte `AVBf`
//! footer (when present) and the `AVB0` vbmeta block (`256 + auth + aux`)
//! without loading whole 100 MB+ partition images into memory.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::{
    read_u64_be, DeriveError, AVBF_FOOTER_SIZE, AVBF_MAGIC, AVB_VBMETA_HEADER_SIZE,
    AVB_VBMETA_MAGIC,
};

/// Upper sanity cap on a single vbmeta struct (`256 + auth + aux`). Real
/// vbmeta blobs are 4–64 KiB; capping at 16 MiB prevents an OOM on a
/// corrupted header.
const MAX_VBMETA_BLOB_BYTES: u64 = 16 * 1024 * 1024;

// Android sparse image constants (`system/core/libsparse/sparse_format.h`).
const SPARSE_MAGIC: [u8; 4] = [0x3a, 0xff, 0x26, 0xed]; // 0xed26ff3a LE
const SPARSE_HEADER_SIZE: usize = 28;
const SPARSE_CHUNK_HEADER_SIZE: usize = 12;
const CHUNK_TYPE_RAW: u16 = 0xCAC1;
const CHUNK_TYPE_FILL: u16 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

#[derive(Debug)]
pub enum ImageReadError {
    Io(io::Error),
    InvalidSparse(String),
    Derive(DeriveError),
}

impl From<io::Error> for ImageReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<DeriveError> for ImageReadError {
    fn from(e: DeriveError) -> Self {
        Self::Derive(e)
    }
}

#[derive(Debug, Clone)]
enum SparseChunkKind {
    Raw { file_offset: u64 },
    Fill { pattern: [u8; 4] },
    DontCare,
}

#[derive(Debug, Clone)]
struct SparseChunk {
    out_start: u64,
    out_len: u64,
    kind: SparseChunkKind,
}

enum ImageBacking {
    Raw {
        file: File,
        size: u64,
    },
    Sparse {
        file: File,
        virtual_size: u64,
        chunks: Vec<SparseChunk>,
    },
}

impl ImageBacking {
    fn open(path: &Path) -> Result<Self, ImageReadError> {
        let mut file = File::open(path)?;
        let file_size = file.metadata()?.len();
        if file_size >= SPARSE_HEADER_SIZE as u64 {
            let mut hdr = [0u8; SPARSE_HEADER_SIZE];
            file.read_exact(&mut hdr)?;
            if hdr[0..4] == SPARSE_MAGIC {
                return Self::open_sparse(file, file_size, &hdr);
            }
        }
        Ok(Self::Raw {
            file,
            size: file_size,
        })
    }

    fn open_sparse(
        mut file: File,
        file_size: u64,
        hdr: &[u8; SPARSE_HEADER_SIZE],
    ) -> Result<Self, ImageReadError> {
        let major = u16::from_le_bytes([hdr[4], hdr[5]]);
        let minor = u16::from_le_bytes([hdr[6], hdr[7]]);
        if major != 1 || minor != 0 {
            return Err(ImageReadError::InvalidSparse(format!(
                "unsupported sparse version {major}.{minor}"
            )));
        }
        let file_hdr_sz = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
        let chunk_hdr_sz = u16::from_le_bytes([hdr[10], hdr[11]]) as usize;
        if file_hdr_sz < SPARSE_HEADER_SIZE || chunk_hdr_sz < SPARSE_CHUNK_HEADER_SIZE {
            return Err(ImageReadError::InvalidSparse(
                "invalid sparse header/chunk header size".to_string(),
            ));
        }
        let block_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
        let total_blocks = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
        let total_chunks = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
        if block_size == 0 || (block_size & 3) != 0 {
            return Err(ImageReadError::InvalidSparse(format!(
                "invalid sparse block size {block_size}"
            )));
        }

        let virtual_size = total_blocks
            .checked_mul(block_size)
            .ok_or_else(|| ImageReadError::InvalidSparse("sparse image size overflow".into()))?;

        file.seek(SeekFrom::Start(file_hdr_sz as u64))?;
        let mut chunks = Vec::with_capacity(total_chunks as usize);
        let mut out_offset = 0u64;
        let mut cur_file_pos = file_hdr_sz as u64;

        for _ in 0..total_chunks {
            let mut ch = [0u8; SPARSE_CHUNK_HEADER_SIZE];
            file.read_exact(&mut ch)?;
            let extra_hdr = (chunk_hdr_sz - SPARSE_CHUNK_HEADER_SIZE) as u64;
            if extra_hdr > 0 {
                file.seek(SeekFrom::Current(extra_hdr as i64))?;
            }
            cur_file_pos = cur_file_pos
                .checked_add(chunk_hdr_sz as u64)
                .ok_or_else(|| ImageReadError::InvalidSparse("chunk offset overflow".into()))?;

            let chunk_type = u16::from_le_bytes([ch[0], ch[1]]);
            let chunk_blocks = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]) as u64;
            let total_sz = u32::from_le_bytes([ch[8], ch[9], ch[10], ch[11]]) as u64;
            if total_sz < chunk_hdr_sz as u64 {
                return Err(ImageReadError::InvalidSparse(
                    "sparse chunk total_sz smaller than header".into(),
                ));
            }
            let data_sz = total_sz - chunk_hdr_sz as u64;
            let out_len = chunk_blocks
                .checked_mul(block_size)
                .ok_or_else(|| ImageReadError::InvalidSparse("chunk output overflow".into()))?;

            match chunk_type {
                CHUNK_TYPE_RAW => {
                    if data_sz != out_len {
                        return Err(ImageReadError::InvalidSparse(format!(
                            "raw chunk data size {data_sz} != {out_len}"
                        )));
                    }
                    if cur_file_pos.checked_add(data_sz).map_or(true, |e| e > file_size) {
                        return Err(ImageReadError::InvalidSparse(
                            "raw chunk extends past end of sparse file".into(),
                        ));
                    }
                    chunks.push(SparseChunk {
                        out_start: out_offset,
                        out_len,
                        kind: SparseChunkKind::Raw {
                            file_offset: cur_file_pos,
                        },
                    });
                    file.seek(SeekFrom::Current(data_sz as i64))?;
                    cur_file_pos += data_sz;
                    out_offset = out_offset
                        .checked_add(out_len)
                        .ok_or_else(|| ImageReadError::InvalidSparse("output offset overflow".into()))?;
                }
                CHUNK_TYPE_FILL => {
                    if data_sz != 4 {
                        return Err(ImageReadError::InvalidSparse(format!(
                            "fill chunk data size {data_sz} != 4"
                        )));
                    }
                    let mut pattern = [0u8; 4];
                    file.read_exact(&mut pattern)?;
                    cur_file_pos += 4;
                    chunks.push(SparseChunk {
                        out_start: out_offset,
                        out_len,
                        kind: SparseChunkKind::Fill { pattern },
                    });
                    out_offset = out_offset
                        .checked_add(out_len)
                        .ok_or_else(|| ImageReadError::InvalidSparse("output offset overflow".into()))?;
                }
                CHUNK_TYPE_DONT_CARE => {
                    if data_sz != 0 {
                        return Err(ImageReadError::InvalidSparse(format!(
                            "dont-care chunk data size {data_sz} != 0"
                        )));
                    }
                    chunks.push(SparseChunk {
                        out_start: out_offset,
                        out_len,
                        kind: SparseChunkKind::DontCare,
                    });
                    out_offset = out_offset
                        .checked_add(out_len)
                        .ok_or_else(|| ImageReadError::InvalidSparse("output offset overflow".into()))?;
                }
                CHUNK_TYPE_CRC32 => {
                    if data_sz != 4 {
                        return Err(ImageReadError::InvalidSparse(format!(
                            "crc32 chunk data size {data_sz} != 4"
                        )));
                    }
                    file.seek(SeekFrom::Current(4))?;
                    cur_file_pos += 4;
                }
                other => {
                    return Err(ImageReadError::InvalidSparse(format!(
                        "unknown sparse chunk type 0x{other:04x}"
                    )));
                }
            }
        }

        let effective_size = virtual_size.max(out_offset);
        Ok(Self::Sparse {
            file,
            virtual_size: effective_size,
            chunks,
        })
    }

    fn size(&self) -> u64 {
        match self {
            Self::Raw { size, .. } => *size,
            Self::Sparse { virtual_size, .. } => *virtual_size,
        }
    }

    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ImageReadError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(DeriveError::MalformedHeader)?;
        if end > self.size() {
            return Err(DeriveError::MalformedHeader.into());
        }

        match self {
            Self::Raw { file, .. } => {
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(buf)?;
                Ok(())
            }
            Self::Sparse { file, chunks, .. } => {
                let mut pos = offset;
                let mut dst_off = 0usize;
                while dst_off < buf.len() {
                    let idx = chunks.partition_point(|c| c.out_start + c.out_len <= pos);
                    let chunk = chunks
                        .get(idx)
                        .ok_or(DeriveError::MalformedHeader)?;
                    if pos < chunk.out_start {
                        return Err(DeriveError::MalformedHeader.into());
                    }
                    let in_chunk = pos - chunk.out_start;
                    let avail = (chunk.out_len - in_chunk) as usize;
                    let take = avail.min(buf.len() - dst_off);
                    let dst = &mut buf[dst_off..dst_off + take];

                    match &chunk.kind {
                        SparseChunkKind::Raw { file_offset } => {
                            file.seek(SeekFrom::Start(file_offset + in_chunk))?;
                            file.read_exact(dst)?;
                        }
                        SparseChunkKind::Fill { pattern } => {
                            for (i, b) in dst.iter_mut().enumerate() {
                                *b = pattern[((in_chunk as usize) + i) & 3];
                            }
                        }
                        SparseChunkKind::DontCare => {
                            dst.fill(0);
                        }
                    }

                    pos += take as u64;
                    dst_off += take;
                }
                Ok(())
            }
        }
    }
}

/// Read the exact AVB vbmeta struct (`256 + auth + aux`) from an image file.
///
/// Mirrors `avbtool`'s `ImageHandler` + `_parse_image`:
/// - Supports both raw partition images and Android sparse images.
/// - Checks the trailing 64-byte `AVBf` footer; if valid, reads from
///   `footer.vbmeta_offset`, otherwise reads from offset `0`.
/// - Reads only the footer, the 256-byte `AVB0` header, and the vbmeta
///   payload rather than loading full partition images into memory.
pub fn read_vbmeta_blob_from_path(path: &Path) -> Result<Vec<u8>, ImageReadError> {
    let mut backing = ImageBacking::open(path)?;
    let image_size = backing.size();
    if image_size < AVB_VBMETA_HEADER_SIZE as u64 {
        return Err(DeriveError::TooSmall.into());
    }

    let mut vbmeta_offset = 0u64;
    if image_size >= AVBF_FOOTER_SIZE as u64 {
        let mut footer = [0u8; AVBF_FOOTER_SIZE];
        backing.read_exact_at(image_size - AVBF_FOOTER_SIZE as u64, &mut footer)?;
        if &footer[0..4] == AVBF_MAGIC {
            let f_off = read_u64_be(&footer[20..28]);
            let f_size = read_u64_be(&footer[28..36]);
            if f_size < AVB_VBMETA_HEADER_SIZE as u64
                || f_off
                    .checked_add(f_size)
                    .map_or(true, |end| end > image_size)
            {
                return Err(DeriveError::MalformedHeader.into());
            }
            vbmeta_offset = f_off;
        }
    }

    let mut header = [0u8; AVB_VBMETA_HEADER_SIZE];
    backing.read_exact_at(vbmeta_offset, &mut header)?;
    if &header[0..4] != AVB_VBMETA_MAGIC {
        return Err(DeriveError::BadMagic.into());
    }

    let auth_size = read_u64_be(&header[12..20]);
    let aux_size = read_u64_be(&header[20..28]);
    let vbmeta_total = (AVB_VBMETA_HEADER_SIZE as u64)
        .checked_add(auth_size)
        .and_then(|x| x.checked_add(aux_size))
        .ok_or(DeriveError::MalformedHeader)?;
    if vbmeta_total > MAX_VBMETA_BLOB_BYTES
        || vbmeta_offset
            .checked_add(vbmeta_total)
            .map_or(true, |end| end > image_size)
    {
        return Err(DeriveError::MalformedHeader.into());
    }

    let mut blob = vec![0u8; vbmeta_total as usize];
    backing.read_exact_at(vbmeta_offset, &mut blob)?;
    Ok(blob)
}

/// Compute the streaming SHA-256 of a file without reading it all into RAM.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("m2p_test_{name}_{}_{ns}.img", std::process::id()))
    }

    fn make_minimal_vbmeta(aux_bytes: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; AVB_VBMETA_HEADER_SIZE];
        v[0..4].copy_from_slice(&AVB_VBMETA_MAGIC[..]);
        v[20..28].copy_from_slice(&(aux_bytes.len() as u64).to_be_bytes());
        v.extend_from_slice(aux_bytes);
        v
    }

    #[test]
    fn read_vbmeta_from_raw_and_footered_and_sparse_file() {
        let vb = make_minimal_vbmeta(b"AUX_TEST");

        // 1. Raw vbmeta file.
        let p_raw = tmp_path("raw");
        std::fs::write(&p_raw, &vb).unwrap();
        assert_eq!(read_vbmeta_blob_from_path(&p_raw).unwrap(), vb);
        let _ = std::fs::remove_file(&p_raw);

        // 2. Footer'd partition image (prefix + vbmeta + padding + AVBf).
        let mut img = vec![0x11u8; 4096];
        let vb_off = img.len() as u64;
        img.extend_from_slice(&vb);
        img.resize(8192 - AVBF_FOOTER_SIZE, 0);
        let mut footer = vec![0u8; AVBF_FOOTER_SIZE];
        footer[0..4].copy_from_slice(&AVBF_MAGIC[..]);
        footer[12..20].copy_from_slice(&4096u64.to_be_bytes());
        footer[20..28].copy_from_slice(&vb_off.to_be_bytes());
        footer[28..36].copy_from_slice(&(vb.len() as u64).to_be_bytes());
        img.extend_from_slice(&footer);

        let p_foot = tmp_path("foot");
        std::fs::write(&p_foot, &img).unwrap();
        assert_eq!(read_vbmeta_blob_from_path(&p_foot).unwrap(), vb);
        let _ = std::fs::remove_file(&p_foot);

        // 3. Android sparse image wrapping the 8192-byte footer'd image
        //    (block_size=4096, 2 RAW chunks).
        let mut sparse = Vec::new();
        sparse.extend_from_slice(&SPARSE_MAGIC);
        sparse.extend_from_slice(&1u16.to_le_bytes()); // major
        sparse.extend_from_slice(&0u16.to_le_bytes()); // minor
        sparse.extend_from_slice(&(SPARSE_HEADER_SIZE as u16).to_le_bytes());
        sparse.extend_from_slice(&(SPARSE_CHUNK_HEADER_SIZE as u16).to_le_bytes());
        sparse.extend_from_slice(&4096u32.to_le_bytes()); // block_size
        sparse.extend_from_slice(&2u32.to_le_bytes()); // total_blocks
        sparse.extend_from_slice(&1u32.to_le_bytes()); // total_chunks
        sparse.extend_from_slice(&0u32.to_le_bytes()); // image_checksum

        // Single RAW chunk covering 2 blocks (8192 bytes).
        sparse.extend_from_slice(&CHUNK_TYPE_RAW.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&2u32.to_le_bytes());
        sparse.extend_from_slice(&((SPARSE_CHUNK_HEADER_SIZE + img.len()) as u32).to_le_bytes());
        sparse.extend_from_slice(&img);

        let p_sparse = tmp_path("sparse");
        let mut f = File::create(&p_sparse).unwrap();
        f.write_all(&sparse).unwrap();
        drop(f);
        assert_eq!(read_vbmeta_blob_from_path(&p_sparse).unwrap(), vb);
        let _ = std::fs::remove_file(&p_sparse);
    }
}
