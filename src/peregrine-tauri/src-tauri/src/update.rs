//! GUI-only self-update.
//!
//! The normal deploy stops the minifilter before touching C:\Peregrine because every user-mode
//! writer except the TRUSTED pid is denied (MiniFilter.c `IsExemptRequest`). This process *is* that
//! pid, so it can rename its own image (Windows allows renaming a loaded image, never deleting it),
//! put the new one in place and relaunch. Kernel images still need the stop window.
//!
//! The staged file lives in C:\PeregrineStage — outside the guarded path, and with `Authenticated
//! Users:Modify` on its ACL — so a medium-IL process can write it. The swap is therefore gated on a
//! detached signature made by the AC's own key: the private key lives in LocalMachine\My and is only
//! usable from an elevated token, which is exactly the boundary being enforced.
//!
//! WinVerifyTrust is not used. On this bench box the inbox `C:\Windows\System32\wintrust.dll` returns
//! TRUST_E_PROVIDER_UNKNOWN (0x800B0001) for *every* file under every parameter shape, while
//! signtool succeeds only because it loads the SDK's own copy of wintrust.dll from its directory.
//! crypt32 (which is what the calls below use) answers correctly, so the gate is: crypt32 verifies
//! the detached CMS signature over SHA-256(image), and the signer leaf it returns must be the AC key.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Sha1 of the "KimiK3 Test Signing" leaf that signs the AC binaries.
const EXPECTED_LEAF_SHA1: [u8; 20] = [
    0x15, 0xEE, 0x67, 0xCC, 0xF4, 0x42, 0xF1, 0x28, 0xD8, 0x90, 0xF2, 0x67, 0x46, 0x07, 0x1E, 0x98,
    0xA2, 0xF7, 0x96, 0x82,
];
/// Where the build scripts drop a candidate GUI image; the sidecar is this path with `.sig` appended.
pub const DEFAULT_STAGE: &str = r"C:\PeregrineStage\peregrine-tauri.exe";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn file_sha256(path: &Path) -> Result<[u8; 32], String> {
    use sha2::Digest;
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Verify `<stage>.sig` against `digest` and return the signer leaf's SHA-1 thumbprint.
///
/// The thumbprint is taken from the certificate crypt32 accepted the signature *with*, and hashed
/// here rather than read through CERT_SHA1_HASH_PROP_ID: crypt32 answers CRYPT_E_NOT_FOUND for that
/// property on a context coming out of a message blob that never went into a store.
unsafe fn signer_thumbprint(sig_path: &Path, digest: &[u8; 32]) -> Result<String, String> {
    use sha1::Digest;
    use windows::Win32::Security::Cryptography::{
        CertFreeCertificateContext, CryptVerifyDetachedMessageSignature, CERT_CONTEXT,
        CRYPT_VERIFY_MESSAGE_PARA, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let blob = std::fs::read(sig_path)
        .map_err(|e| format!("no sidecar at {}: {e}", sig_path.display()))?;
    let mut para = CRYPT_VERIFY_MESSAGE_PARA::default();
    para.cbSize = std::mem::size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32;
    para.dwMsgAndCertEncodingType = X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0;
    let to_be_signed = [digest.as_ptr()];
    let cb_to_be_signed = [digest.len() as u32];
    let mut cert: *mut CERT_CONTEXT = std::ptr::null_mut();
    let verdict = CryptVerifyDetachedMessageSignature(
        &para,
        0,
        &blob,
        1,
        to_be_signed.as_ptr(),
        cb_to_be_signed.as_ptr(),
        Some(&mut cert),
    );
    let result = (|| -> Result<String, String> {
        verdict.map_err(|e| format!("sidecar signature invalid for this image: {e}"))?;
        if cert.is_null() {
            return Err("signature verified with no signer certificate".to_string());
        }
        let der = std::slice::from_raw_parts((*cert).pbCertEncoded, (*cert).cbCertEncoded as usize);
        let mut hasher = sha1::Sha1::new();
        hasher.update(der);
        Ok(hex(&hasher.finalize()))
    })();
    let _ = CertFreeCertificateContext(Some(cert as *const CERT_CONTEXT));
    result
}

/// Detached restart of `exe` with its own console-less std handles. A GUI that inherits a dead
/// console blocks forever on its first eprintln!, so both streams go to files next to the image.
fn spawn_replacement(exe: &Path, dir: &Path) -> Result<&'static str, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const DETACHED_PROCESS: u32 = 0x0000_0800;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    // Breakaway fails when the parent sits in a job that forbids it, so try with and without.
    let mut last = String::from("no spawn attempt ran");
    for flags in [
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
    ] {
        let attempt = (|| -> Result<(), String> {
            let out = std::fs::File::create(dir.join("gui_stdout.txt"))
                .map_err(|e| format!("stdout log: {e}"))?;
            let err = std::fs::File::create(dir.join("gui_stderr.txt"))
                .map_err(|e| format!("stderr log: {e}"))?;
            Command::new(exe)
                .current_dir(dir)
                .stdin(Stdio::null())
                .stdout(Stdio::from(out))
                .stderr(Stdio::from(err))
                .creation_flags(flags)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("spawn {}: {e}", exe.display()))
        })();
        match attempt {
            Ok(()) => {
                return Ok(if flags & CREATE_BREAKAWAY_FROM_JOB != 0 {
                    " (detached, out of job)"
                } else {
                    " (detached)"
                })
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub fn install_update(stage: Option<String>) -> Result<String, String> {
    let requested = stage.unwrap_or_else(|| DEFAULT_STAGE.to_string());
    let own = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = own.parent().ok_or("running image has no directory")?.to_path_buf();
    // Canonical forms are compared only: CreateProcess rejects a \\?\ path, and canonicalize is what
    // makes "same file written differently" comparable.
    let own_canon = own.canonicalize().map_err(|e| format!("current_exe: {e}"))?;

    let src_path = Path::new(&requested);
    if !src_path.is_absolute() {
        return Err(format!("stage path must be absolute: {requested}"));
    }
    let src = src_path
        .canonicalize()
        .map_err(|e| format!("staged image not reachable: {e}"))?;
    if !src.is_file() {
        return Err(format!("no staged file at {}", src.display()));
    }
    if src == own_canon {
        return Err("the staged image is the one already running".to_string());
    }

    let digest = file_sha256(&src)?;
    let sig_path = PathBuf::from(format!("{}.sig", src.display()));
    let thumb = unsafe { signer_thumbprint(&sig_path, &digest) }?;
    if thumb != hex(&EXPECTED_LEAF_SHA1) {
        return Err(format!(
            "staged image signed by {thumb} — refusing (expected {})",
            hex(&EXPECTED_LEAF_SHA1)
        ));
    }

    let tmp: PathBuf = dir.join("peregrine-tauri.exe.new");
    let old: PathBuf = dir.join("peregrine-tauri.exe.old");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(&src, &tmp).map_err(|e| format!("copy staged image: {e}"))?;
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&own, &old)
        .map_err(|e| format!("rename running image aside: {e} (nothing swapped)"))?;
    if let Err(e) = std::fs::rename(&tmp, &own) {
        let _ = std::fs::rename(&old, &own);
        return Err(format!("install staged image: {e} (rolled the old one back)"));
    }

    let note = spawn_replacement(&own, &dir)?;
    let _ = std::fs::remove_file(&old);
    Ok(format!(
        "image swapped to {}, this GUI is exiting{note}",
        src.display()
    ))
}
