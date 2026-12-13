use crate::Invalid;

const STATELESS: u8 = 0xff;
const STATELESS_SIGNATURE_LEN: usize = 5777;

/// The length `OP_CHECKSHRINCS` takes for a signature whose first byte is `first`,
/// without a hash type byte. `0xff` marks a stateless signature, any other byte a
/// stateful one of depth `255 - first`.
pub fn signature_len(first: u8) -> usize {
    if first == STATELESS {
        return STATELESS_SIGNATURE_LEN;
    }
    let depth = usize::from(STATELESS - first);
    1 + 16 + depth.min(64).div_ceil(8) + 2 + 512 + 16 * depth
}

/// A signature may carry one more byte, its hash type, which is never
/// `SIGHASH_DEFAULT` (`0x00`).
pub fn validate_signature(signature: &[u8]) -> Result<(), Invalid> {
    let invalid = Invalid::ShrincsSignatureLength(signature.len());
    let (Some(&first), Some(&last)) = (signature.first(), signature.last()) else {
        return Err(invalid);
    };
    let len = signature_len(first);
    match signature.len() {
        found if found == len => Ok(()),
        found if found == len + 1 && last != 0 => Ok(()),
        _ => Err(invalid),
    }
}
