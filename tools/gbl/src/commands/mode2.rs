//! `gbl mode2` — mode-2 profile derive / compile / build.
//!
//! Replaces `tools/mode2-profile/mode2-profile.c`:
//!
//! - `gbl mode2 derive <vbmeta> -o <out.toml> [--images-dir <dir>]` — port of
//!   `mode2-profile derive`. Extracts the vbmeta blob + any `CHAIN_PARTITION`
//!   sibling images (`boot.img`, `recovery.img`, `vbmeta_system.img`, ...),
//!   derives `rot_digest` / `pubkey_digest` / chained `vbh`, encodes
//!   `os_version` + `spl`, and writes the TOML with byte-for-byte parity with
//!   the Python reference (`scripts/mode2-profile.py`).
//! - `gbl mode2 compile <in.toml> -o <out.bin>` — port of `mode2-profile compile`.
//!   Validates the TOML and writes a 120-byte binary via
//!   `mode2_profile_core::compile`.
//! - `gbl mode2 build <vbmeta> -o <out.bin> [--images-dir <dir>]` — composite:
//!   derive into an in-memory TOML, then compile into a binary.

use std::path::{Path, PathBuf};

use clap::{Args as ClapArgs, Parser, Subcommand};

use mode2_profile_core::image_io::{read_vbmeta_blob_from_path, sha256_file, ImageReadError};
use mode2_profile_core::DeriveError;

use super::GblError;

#[derive(Parser, Debug)]
#[command(about = "Mode-2 profile derive/compile/build")]
pub struct Args {
    #[command(subcommand)]
    sub: Sub,
}

#[derive(Subcommand, Debug)]
enum Sub {
    /// Derive a profile TOML from a stock vbmeta image.
    Derive(DeriveArgs),
    /// Compile a profile TOML into a 120-byte binary.
    Compile(CompileArgs),
    /// Composite: derive into a temp TOML, then compile.
    Build(BuildArgs),
}

#[derive(ClapArgs, Debug)]
struct DeriveArgs {
    /// Stock vbmeta image (positional, matches the legacy CLI).
    vbmeta: PathBuf,
    /// Output TOML path.
    #[arg(short)]
    o: PathBuf,
    /// Directory containing CHAIN_PARTITION sibling images (defaults to
    /// the parent directory of <VBMETA>).
    #[arg(long)]
    images_dir: Option<PathBuf>,
    /// Fail instead of falling back to root-only vbh when none of the
    /// CHAIN_PARTITION sibling images are found.
    #[arg(long)]
    require_chain: bool,
}

#[derive(ClapArgs, Debug)]
struct CompileArgs {
    /// Input TOML path.
    toml: PathBuf,
    /// Output binary path.
    #[arg(short)]
    o: PathBuf,
}

#[derive(ClapArgs, Debug)]
struct BuildArgs {
    /// Stock vbmeta image.
    vbmeta: PathBuf,
    /// Output binary path (the intermediate TOML is buffered in memory).
    #[arg(short)]
    o: PathBuf,
    /// Directory containing CHAIN_PARTITION sibling images (defaults to
    /// the parent directory of <VBMETA>).
    #[arg(long)]
    images_dir: Option<PathBuf>,
    /// Fail instead of falling back to root-only vbh when none of the
    /// CHAIN_PARTITION sibling images are found.
    #[arg(long)]
    require_chain: bool,
}

pub fn run(args: Args) -> Result<(), GblError> {
    match args.sub {
        Sub::Derive(a) => do_derive(
            &a.vbmeta,
            &a.o,
            a.images_dir.as_deref(),
            a.require_chain,
        ),
        Sub::Compile(a) => do_compile(&a.toml, &a.o),
        Sub::Build(a) => {
            // derive -> in-memory TOML -> compile -> write binary.
            let toml = derive_to_string(&a.vbmeta, a.images_dir.as_deref(), a.require_chain)?;
            let bin = mode2_profile_core::compile(&toml).map_err(|e| {
                GblError::runtime(format!("error: compile: {:?}", e))
            })?;
            std::fs::write(&a.o, &bin).map_err(|e| {
                GblError::runtime(format!(
                    "error: cannot write {}: {}",
                    a.o.display(),
                    e
                ))
            })?;
            println!("wrote {} ({} bytes)", a.o.display(), bin.len());
            Ok(())
        }
    }
}

fn do_compile(input: &Path, output: &Path) -> Result<(), GblError> {
    let toml_str = std::fs::read_to_string(input).map_err(|e| {
        GblError::runtime(format!(
            "error: cannot open {}: {}",
            input.display(),
            e
        ))
    })?;
    let bin = mode2_profile_core::compile(&toml_str).map_err(|e| {
        let msg = match e {
            mode2_profile_core::CompileError::MalformedToml(_) => {
                "error: malformed profile TOML".to_string()
            }
            mode2_profile_core::CompileError::MissingOrBadType(_) => {
                "error: missing key or wrong type in profile".to_string()
            }
            mode2_profile_core::CompileError::OutOfRange { .. } => {
                "error: integer key out of range in profile".to_string()
            }
            mode2_profile_core::CompileError::BadDigest(_) => {
                "error: digest field is not 64 lowercase-hex chars".to_string()
            }
            mode2_profile_core::CompileError::UnknownKey(_) => {
                "error: unknown key in profile".to_string()
            }
        };
        GblError::runtime(msg)
    })?;
    if bin.len() != mode2_profile_core::GBL_M2P_SIZE {
        return Err(GblError::runtime(format!(
            "error: compile produced {} bytes (expected {})",
            bin.len(),
            mode2_profile_core::GBL_M2P_SIZE
        )));
    }
    std::fs::write(output, &bin).map_err(|e| {
        let _ = std::fs::remove_file(output);
        GblError::runtime(format!("error: write failed: {}: {}", output.display(), e))
    })?;
    println!("wrote {} ({} bytes)", output.display(), bin.len());
    Ok(())
}

fn map_derive_error(path: &Path, err: DeriveError) -> GblError {
    let msg = match err {
        DeriveError::TooSmall => {
            format!("error: {}: too small to be a vbmeta image", path.display())
        }
        DeriveError::BadMagic => {
            format!("error: {}: not a vbmeta image (bad magic)", path.display())
        }
        DeriveError::MalformedHeader => {
            format!("error: {}: malformed vbmeta header", path.display())
        }
        DeriveError::NoPublicKey => {
            format!("error: {}: vbmeta has no public key (unsigned?)", path.display())
        }
        DeriveError::PublicKeyPastAux => {
            format!("error: {}: public key extends past aux block", path.display())
        }
        DeriveError::DescriptorsPastAux => {
            format!("error: {}: descriptors extend past aux block", path.display())
        }
        DeriveError::NoOsVersionProperty => {
            "error: vbmeta has no com.android.build.boot.os_version \
             (or init_boot.os_version) property"
                .to_string()
        }
        DeriveError::NoSecurityPatchProperty => {
            "error: vbmeta has no com.android.build.boot.security_patch \
             (or init_boot.security_patch) property"
                .to_string()
        }
        DeriveError::OsVersionOutOfRange => {
            format!("error: {}: OS version component exceeds bit limit", path.display())
        }
        DeriveError::SplOutOfRange => {
            format!("error: {}: SPL out of range", path.display())
        }
        DeriveError::SplMalformed => {
            format!("error: {}: unrecognized security patch (expected YYYY-MM-DD)", path.display())
        }
    };
    GblError::runtime(msg)
}

fn read_vbmeta_for_cli(path: &Path) -> Result<Vec<u8>, GblError> {
    read_vbmeta_blob_from_path(path).map_err(|e| match e {
        ImageReadError::Io(io_err) => {
            GblError::runtime(format!("error: cannot open {}: {}", path.display(), io_err))
        }
        ImageReadError::InvalidSparse(msg) => {
            GblError::runtime(format!("error: {}: invalid sparse image: {}", path.display(), msg))
        }
        ImageReadError::Derive(de) => map_derive_error(path, de),
    })
}

fn resolve_sibling_image(search_dir: &Path, part_name: &str, ext: Option<&str>) -> PathBuf {
    if let Some(ext) = ext.filter(|s| !s.is_empty()) {
        return search_dir.join(format!("{part_name}.{ext}"));
    }
    let plain = search_dir.join(part_name);
    if plain.is_file() {
        return plain;
    }
    search_dir.join(format!("{part_name}.img"))
}

/// Build the derived TOML as a String — shared by `gbl mode2 derive` and
/// `gbl mode2 build`. The exact format mirrors the Python `cmd_derive`
/// output byte-for-byte.
fn derive_to_string(
    vbmeta_path: &Path,
    images_dir: Option<&Path>,
    require_chain: bool,
) -> Result<String, GblError> {
    if let Some(dir) = images_dir {
        if !dir.is_dir() {
            return Err(GblError::runtime(format!(
                "error: --images-dir is not a directory: {}",
                dir.display()
            )));
        }
    }

    let root_blob = read_vbmeta_for_cli(vbmeta_path)?;
    let chain_parts = mode2_profile_core::chain_partition_names(&root_blob)
        .map_err(|e| map_derive_error(vbmeta_path, e))?;

    let search_dir = match images_dir {
        Some(d) => d,
        None => match vbmeta_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        },
    };
    let ext = vbmeta_path.extension().and_then(|e| e.to_str());

    let mut found: Vec<(String, PathBuf)> = Vec::new();
    let mut missing: Vec<(String, PathBuf)> = Vec::new();
    for part in &chain_parts {
        let cand = resolve_sibling_image(search_dir, part, ext);
        if cand.is_file() {
            found.push((part.clone(), cand));
        } else {
            missing.push((part.clone(), cand));
        }
    }

    let mut chained_blobs: Vec<Vec<u8>> = Vec::new();
    let mut chained_names: Vec<String> = Vec::new();
    if !chain_parts.is_empty() {
        if missing.is_empty() {
            for (name, path) in &found {
                chained_blobs.push(read_vbmeta_for_cli(path)?);
                chained_names.push(name.clone());
            }
        } else if !found.is_empty() || images_dir.is_some() || require_chain {
            let missing_list: Vec<String> = missing
                .iter()
                .map(|(_, p)| p.display().to_string())
                .collect();
            return Err(GblError::runtime(format!(
                "error: vbmeta chains [{}] in {}, missing sibling image(s): {}",
                chain_parts.join(", "),
                search_dir.display(),
                missing_list.join(", "),
            )));
        } else {
            eprintln!(
                "warning: vbmeta defines chain partitions ({}) but none were found in {}; \
                 vbh covers root vbmeta only (RKP will report vbmeta_digest: NOT_APPROVED on \
                 chained AVB devices — pass --images-dir or keep sibling images alongside vbmeta)",
                chain_parts.join(", "),
                search_dir.display(),
            );
        }
    }

    let chained_slices: Vec<&[u8]> = chained_blobs.iter().map(|v| v.as_slice()).collect();
    let info = mode2_profile_core::derive_detailed_with_chained(&root_blob, &chained_slices)
        .map_err(|e| map_derive_error(vbmeta_path, e))?;

    let src_sha = sha256_file(vbmeta_path).map_err(|e| {
        GblError::runtime(format!(
            "error: cannot read {}: {}",
            vbmeta_path.display(),
            e
        ))
    })?;
    let src_sha_hex = hex64(&src_sha);

    let rot_hex = hex64(&info.profile.rot_digest);
    let pk_hex = hex64(&info.profile.pubkey_digest);
    let vbh_hex = hex64(&info.profile.vbh);

    let vbmeta_str = vbmeta_path.to_string_lossy();
    let chained_line = if chained_names.is_empty() {
        String::new()
    } else {
        format!("# chained: {}\n", chained_names.join(", "))
    };

    let out = format!(
        "# generated by mode2-profile derive\n\
         # source: PosixPath('{vbmeta_str}')\n\
         # sha256: {src_sha_hex}\n\
         {chained_line}\
         # os_version: '{}' -> 0x{:x}   spl: '{}' -> 0x{:x}\n\
         version        = 1\n\
         is_unlocked    = 0\n\
         color          = 0\n\
         system_version = 0x{:x}\n\
         system_spl     = 0x{:x}\n\
         rot_digest     = \"{rot_hex}\"\n\
         pubkey_digest  = \"{pk_hex}\"\n\
         vbh            = \"{vbh_hex}\"\n",
        info.os_version,
        info.profile.system_version,
        info.security_patch,
        info.profile.system_spl,
        info.profile.system_version,
        info.profile.system_spl,
    );

    Ok(out)
}

fn do_derive(
    vbmeta_path: &Path,
    out_path: &Path,
    images_dir: Option<&Path>,
    require_chain: bool,
) -> Result<(), GblError> {
    let toml = derive_to_string(vbmeta_path, images_dir, require_chain)?;
    std::fs::write(out_path, &toml).map_err(|e| {
        let _ = std::fs::remove_file(out_path);
        GblError::runtime(format!(
            "error: write failed for {}: {}",
            out_path.display(),
            e
        ))
    })?;
    println!("wrote {}", out_path.display());
    print_derive_commentary(&toml);
    Ok(())
}

/// Emit the post-write digest block to stdout — matches mode2-profile derive's
/// trailing commentary block byte-for-byte.
fn print_derive_commentary(toml: &str) {
    let mut rot_hex = "";
    let mut pk_hex = "";
    let mut vbh_hex = "";
    let mut chained_line = String::new();
    let mut os_line = String::new();
    let mut spl_line = String::new();
    for line in toml.lines() {
        if let Some(s) = line.strip_prefix("# chained: ") {
            chained_line = format!("  chained       = {}", s);
        } else if let Some(s) = line.strip_prefix("# os_version: ") {
            if let Some((osv, spl)) = s.split_once("   spl: ") {
                os_line = format!("  os_version    = {}", osv);
                spl_line = format!("  spl           = {}", spl);
            }
        } else if let Some(rest) = line.strip_prefix("rot_digest     = \"") {
            if let Some(end) = rest.find('"') {
                rot_hex = &rest[..end];
            }
        } else if let Some(rest) = line.strip_prefix("pubkey_digest  = \"") {
            if let Some(end) = rest.find('"') {
                pk_hex = &rest[..end];
            }
        } else if let Some(rest) = line.strip_prefix("vbh            = \"") {
            if let Some(end) = rest.find('"') {
                vbh_hex = &rest[..end];
            }
        }
    }
    println!("  rot_digest    = {rot_hex}");
    println!("  pubkey_digest = {pk_hex}");
    println!("  vbh           = {vbh_hex}");
    if !chained_line.is_empty() {
        println!("{chained_line}");
    }
    if !os_line.is_empty() {
        println!("{os_line}");
    }
    if !spl_line.is_empty() {
        println!("{spl_line}");
    }
}

fn hex64(d: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

const HEX: &[u8; 16] = b"0123456789abcdef";
