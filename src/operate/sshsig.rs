//! SSH signatures for approvals and cancellations (ADR 0005 §4.2, §10 M-3,
//! §11 H-2, L-4).
//!
//! The SSHSIG parser, the strict `allowed_signers` parser and the
//! `ssh-keygen -Y` calls live in [`crate::sshsig`] (moved there unchanged in
//! v1.19.0 G-1 S1 so that third-party plugin packages can use them, ADR 0011
//! §9 C-7). This module keeps the interface `operate` always had: the same
//! types and functions, every error with the `operate: ` prefix, and the
//! approval policy check [`check`].

use std::path::Path;

use super::err;
use crate::error::{Result, SinterError};

pub use crate::sshsig::{
    b64decode, blob_type, fingerprint, Sig, Signer, Signers, Verified, FLAG_UP, FLAG_UV,
    MIN_OPENSSH,
};

/// The `operate: ` prefix of every error of this module (as before the move).
fn op<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e: SinterError| err(e.message))
}

/// [`crate::sshsig::parse`].
pub fn parse(armored: &[u8], ns: &str) -> Result<Sig> {
    op(crate::sshsig::parse(armored, ns))
}

/// [`crate::sshsig::parse_signers`].
pub fn parse_signers(bytes: &[u8]) -> Result<Signers> {
    op(crate::sshsig::parse_signers(bytes))
}

/// [`Signers::principal_for`].
pub fn principal_for<'a>(signers: &'a Signers, pubkey: &[u8], ns: &str) -> Result<&'a Signer> {
    op(signers.principal_for(pubkey, ns))
}

/// [`crate::sshsig::keygen_verify`].
pub fn keygen_verify(
    keygen: &Path,
    signers: &Signers,
    principal: &str,
    ns: &str,
    sig: &Sig,
    msg: &[u8],
) -> Result<()> {
    op(crate::sshsig::keygen_verify(
        keygen, signers, principal, ns, sig, msg,
    ))
}

/// [`crate::sshsig::keygen_sign`].
pub fn keygen_sign(keygen: &Path, key: &Path, ns: &str, msg: &[u8]) -> Result<Vec<u8>> {
    op(crate::sshsig::keygen_sign(keygen, key, ns, msg))
}

/// [`crate::sshsig::public_blob_of`].
pub fn public_blob_of(keygen: &Path, key: &Path) -> Result<Vec<u8>> {
    op(crate::sshsig::public_blob_of(keygen, key))
}

/// [`crate::sshsig::openssh_version`].
pub fn openssh_version() -> Result<(u32, u32)> {
    op(crate::sshsig::openssh_version())
}

/// The policy check of a set of signatures over `msg` (§4.2, §10 M-3,
/// §11 H-2): every signature parses, verifies and belongs to a principal
/// allowed for every target; `sk-*` with user presence when required, user
/// verification when required; two distinct principals and keys when any
/// target is `two_person`.
#[allow(clippy::too_many_arguments)]
pub fn check(
    keygen: &Path,
    policy: &super::policy::Policy,
    signers: &Signers,
    sigs: &[Vec<u8>],
    ns: &str,
    msg: &[u8],
    targets: &[String],
    high: bool,
) -> Result<Vec<Verified>> {
    if sigs.is_empty() {
        return Err(err(
            "refused: no signature (unsigned approvals are never accepted)",
        ));
    }
    let mut out: Vec<Verified> = Vec::new();
    for raw in sigs {
        let s = parse(raw, ns)?;
        let signer = principal_for(signers, &s.pubkey, ns)?;
        for t in targets {
            let tp = policy.target(t)?;
            if !tp.principals.iter().any(|p| p == &signer.principal) {
                return Err(err(format!(
                    "signature refused: principal {} may not approve for target {}",
                    signer.principal, t
                )));
            }
        }
        let flags = s.sk_flags.unwrap_or(0);
        let up = s.is_sk() && flags & FLAG_UP != 0;
        let uv = s.is_sk() && flags & FLAG_UV != 0;
        if policy.needs_sk(high) && !s.is_sk() {
            return Err(err(
                "signature refused: the policy requires an sk-* (FIDO2) approver key (require_sk)",
            ));
        }
        if s.is_sk() && !up && policy.needs_sk(high) {
            return Err(err(
                "signature refused: the sk signature lacks the user-presence flag",
            ));
        }
        // Checked from the flags inside the signature, not the key type: a
        // non-sk signature never carries user verification.
        if policy.needs_uv(high) && !uv {
            return Err(err(
                "signature refused: the policy requires user verification (sk-* key with PIN) for this class (require_verify_required)",
            ));
        }
        keygen_verify(keygen, signers, &signer.principal, ns, &s, msg)?;
        let v = Verified {
            principal: signer.principal.clone(),
            fingerprint: s.fingerprint(),
            key_type: s.key_type.clone(),
            up,
            uv,
        };
        if out
            .iter()
            .any(|o| o.fingerprint == v.fingerprint || o.principal == v.principal)
        {
            return Err(err(
                "signature refused: two signatures from the same principal or the same key",
            ));
        }
        out.push(v);
    }
    let two = targets
        .iter()
        .any(|t| policy.targets.get(t).map(|p| p.two_person).unwrap_or(false));
    if two && out.len() < 2 {
        return Err(err(
            "refused: two_person needs signatures from two different principals with two different keys",
        ));
    }
    if !two && out.len() > 1 {
        return Err(err("refused: more signatures than the policy expects"));
    }
    Ok(out)
}
