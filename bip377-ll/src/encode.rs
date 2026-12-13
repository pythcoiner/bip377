use alloc::{string::String, vec::Vec};

use crate::{
    DIRECTION_REQUEST, DIRECTION_RESPONSE, ErrorInfo, Invalid, MAGIC, MAX_DESCRIPTOR_ALIAS,
    MessageType, REQUEST_ID_LEN, RequestId, STATUS_ERROR, STATUS_OK, VERSION_1, types::ShrincsKey,
};
#[cfg(feature = "coordinator")]
use crate::{Request, VERSION_2, request, types::DerivationPath};
#[cfg(feature = "signer")]
use crate::{
    Response, SignResponseKind, response, sp,
    types::{ExtendedKey, PublicKey, TAP_LEAF_HASH_LEN},
};

#[cfg(feature = "signer")]
const ERROR_CODE_FUTURE_MIN: u8 = 0x10;
#[cfg(feature = "signer")]
const ERROR_CODE_FUTURE_MAX: u8 = 0xfe;
#[cfg(feature = "signer")]
const NETWORKS_MASK: u8 = response::Networks::MAINNET
    | response::Networks::TESTNET
    | response::Networks::SIGNET
    | response::Networks::REGTEST;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Invalid(Invalid),
    PathTooLong(usize),
    ReservedCapabilityBits(u32),
    ErrorCodeOutOfRange(u8),
    StringTooLong { len: usize, max: usize },
    StringNul,
    Unreachable,
    DefinedSignatureKind(u8),
    ReservedNetworkBits(u8),
    DefinedState(u8),
    DefinedReleaseFlag(u8),
    UnreadableRequestError(u8),
}

impl Error {
    pub fn info(&self) -> ErrorInfo {
        match self {
            Self::Invalid(error) => error.info(),
            Self::PathTooLong(_) => {
                error_info!(300, "derivation path does not fit the one-byte child count")
            }
            Self::ReservedCapabilityBits(_) => error_info!(302, "reserved capability bits are set"),
            Self::ErrorCodeOutOfRange(_) => {
                error_info!(303, "unknown error code is outside the reserved range")
            }
            Self::StringTooLong { .. } => error_info!(306, "string exceeds the maximum length"),
            Self::StringNul => error_info!(307, "string contains a nul byte"),
            Self::Unreachable => error_info!(309, "unreachable encoder branch"),
            Self::DefinedSignatureKind(_) => {
                error_info!(
                    310,
                    "unknown signature entry uses a defined or reserved kind"
                )
            }
            Self::ReservedNetworkBits(_) => error_info!(311, "reserved network bits are set"),
            Self::DefinedState(_) => error_info!(312, "unknown signer state uses a defined value"),
            Self::DefinedReleaseFlag(_) => {
                error_info!(313, "unknown release flag uses a defined value")
            }
            Self::UnreadableRequestError(_) => {
                error_info!(314, "unreadable request reply must carry ERROR 0x03")
            }
        }
    }
}

error_display!(Error);

impl From<Invalid> for Error {
    fn from(error: Invalid) -> Self {
        Self::Invalid(error)
    }
}

#[cfg(feature = "coordinator")]
pub fn encode_request(request: &Request) -> Result<Vec<u8>, Error> {
    let mut out = envelope(
        request.body.message_type(),
        request_version(&request.body),
        false,
        false,
        request.id,
    );
    encode_request_body(&mut out, &request.body)?;
    Ok(out)
}

#[cfg(feature = "signer")]
pub fn encode_response(response: &Response) -> Result<Vec<u8>, Error> {
    response.validate()?;
    // only the signer is bound to answer 0x03, so the decoder does not check it
    if let response::Body::Error(body) = &response.body {
        if body.message_type == MessageType::UnreadableRequest
            && body.error != response::Error::MalformedRequest
        {
            return Err(Error::UnreadableRequestError(body.error.value()));
        }
    }
    let status = matches!(response.body, response::Body::Error(_));
    let mut out = envelope(
        response.body.message_type(),
        VERSION_1,
        true,
        status,
        response.id,
    );
    encode_response_body(&mut out, &response.body)?;
    Ok(out)
}

// The lowest version holding the message's fields, so a parser of an older version
// reads every message that does not need a newer field.
#[cfg(feature = "coordinator")]
fn request_version(body: &request::Body) -> u8 {
    match body {
        request::Body::VerifyAddress(request) if request.shrincs_keys.is_some() => VERSION_2,
        _ => VERSION_1,
    }
}

fn envelope(
    message_type: MessageType,
    version: u8,
    response: bool,
    error: bool,
    id: RequestId,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + 2 /* VERSION */ + REQUEST_ID_LEN);
    out.extend_from_slice(MAGIC);
    out.push(version);
    out.push(
        message_type.value()
            | if response {
                DIRECTION_RESPONSE
            } else {
                DIRECTION_REQUEST
            }
            | if error { STATUS_ERROR } else { STATUS_OK },
    );
    out.extend_from_slice(&id.0);
    out
}

#[cfg(feature = "coordinator")]
fn encode_request_body(out: &mut Vec<u8>, body: &request::Body) -> Result<(), Error> {
    match body {
        request::Body::GetInfo => Ok(()),
        request::Body::GetKeys(request) => encode_get_keys_request(out, request),
        request::Body::RegisterDescriptor(request) => {
            encode_register_descriptor_request(out, request)
        }
        request::Body::VerifyAddress(request) => encode_verify_address_request(out, request),
        request::Body::Sign(request) => encode_sign_request(out, request),
        request::Body::PrepareNonces(request) => encode_prepare_nonces(out, request),
        request::Body::UnregisterDescriptor(request) => {
            write_descriptor_alias(out, &request.descriptor_alias)
        }
        request::Body::IssueShrincsKeys(request) => encode_issue_shrincs_keys(out, request),
    }
}

#[cfg(feature = "signer")]
fn encode_response_body(out: &mut Vec<u8>, body: &response::Body) -> Result<(), Error> {
    match body {
        response::Body::Info(response) => encode_info_response(out, response),
        response::Body::Keys(response) => encode_keys_response(out, response),
        response::Body::Registration(response) => encode_registration_response(out, response),
        response::Body::AddressUri(response) => encode_address_uri_response(out, response),
        response::Body::Signed(response) => encode_signed_response(out, response),
        response::Body::NoncesPrepared(response) => encode_nonces_prepared(out, response),
        response::Body::Unregistered(response) => {
            write_descriptor_alias(out, &response.descriptor_alias)
        }
        response::Body::ShrincsKeysIssued(response) => encode_shrincs_keys_issued(out, response),
        response::Body::Error(response) => encode_error_response(out, response),
    }
}

#[cfg(feature = "coordinator")]
fn encode_get_keys_request(out: &mut Vec<u8>, request: &request::GetKeys) -> Result<(), Error> {
    write_vec(out, &request.keys, write_path)
}

#[cfg(feature = "coordinator")]
fn encode_register_descriptor_request(
    out: &mut Vec<u8>,
    request: &request::RegisterDescriptor,
) -> Result<(), Error> {
    write_descriptor_alias(out, &request.descriptor_alias)?;
    write_option(out, request.descriptor.as_ref(), write_descriptor_body)
}

#[cfg(feature = "coordinator")]
fn encode_verify_address_request(
    out: &mut Vec<u8>,
    request: &request::VerifyAddress,
) -> Result<(), Error> {
    write_descriptor_alias(out, &request.descriptor_alias)?;
    write_path(out, &request.derivation_path)?;
    write_option(out, request.address.as_ref(), write_string)?;
    write_option(out, request.descriptor.as_ref(), write_descriptor_body)?;
    write_option(out, request.proof.as_ref(), |out, bytes| {
        write_bytes(out, bytes)
    })?;
    // absent, the message is version 1, which ends at POR
    if let Some(entries) = &request.shrincs_keys {
        write_option(out, Some(entries), |out, entries| {
            write_vec(out, entries, write_shrincs_key_entry)
        })?;
    }
    Ok(())
}

#[cfg(feature = "coordinator")]
fn write_shrincs_key_entry(
    out: &mut Vec<u8>,
    entry: &request::ShrincsKeyEntry,
) -> Result<(), Error> {
    out.extend_from_slice(&entry.fingerprint.0);
    write_path(out, &entry.derivation_path)?;
    write_shrincs_key(out, &entry.key)
}

#[cfg(feature = "coordinator")]
fn encode_sign_request(out: &mut Vec<u8>, request: &request::Sign) -> Result<(), Error> {
    write_vec(out, &request.descriptors, write_descriptor)?;
    write_bytes(out, &request.psbt)?;
    write_option(out, request.want_kind.as_ref(), |out, kind| {
        out.push(kind.value());
        Ok(())
    })?;
    write_bool(out, &request.accept_trimmed)
}

#[cfg(feature = "coordinator")]
fn encode_prepare_nonces(out: &mut Vec<u8>, request: &request::PrepareNonces) -> Result<(), Error> {
    request.validate()?;
    write_option(out, request.session_id.as_ref(), write_array)?;
    write_option(out, request.session_ref.as_ref(), write_array)?;
    write_option(out, request.descriptor.as_ref(), write_descriptor)?;
    out.extend_from_slice(&request.max_inputs.to_be_bytes());
    write_path(out, &request.derivation_path)?;
    out.extend_from_slice(&request.start.to_be_bytes());
    write_option(out, request.end.as_ref(), |out, end| {
        out.extend_from_slice(&end.to_be_bytes());
        Ok(())
    })
}

#[cfg(feature = "signer")]
fn encode_nonces_prepared(
    out: &mut Vec<u8>,
    response: &response::NoncesPrepared,
) -> Result<(), Error> {
    let session = response.session.as_ref();
    write_option(out, session.map(|session| &session.session_id), write_array)?;
    write_option(
        out,
        session.map(|session| &session.session_ref),
        write_array,
    )?;
    write_vec(out, &response.nonces, write_array)
}

#[cfg(feature = "coordinator")]
fn encode_issue_shrincs_keys(
    out: &mut Vec<u8>,
    request: &request::IssueShrincsKeys,
) -> Result<(), Error> {
    request.validate()?;
    write_option(out, request.descriptor.as_ref(), write_descriptor)?;
    write_path(out, &request.derivation_path)?;
    out.extend_from_slice(&request.leg.to_be_bytes());
    out.extend_from_slice(&request.start.to_be_bytes());
    write_option(out, request.end.as_ref(), |out, end| {
        out.extend_from_slice(&end.to_be_bytes());
        Ok(())
    })
}

#[cfg(feature = "signer")]
fn encode_shrincs_keys_issued(
    out: &mut Vec<u8>,
    response: &response::ShrincsKeysIssued,
) -> Result<(), Error> {
    response.validate()?;
    write_vec(out, &response.keys, write_shrincs_key)
}

#[cfg(feature = "signer")]
fn encode_keys_response(out: &mut Vec<u8>, response: &response::Keys) -> Result<(), Error> {
    write_vec(out, &response.keys, write_extended_key)?;
    out.extend_from_slice(&response.fingerprint.0);
    write_string(out, &response.vendor)?;
    write_string(out, &response.model)?;
    write_version(out, &response.version)?;
    write_capabilities(out, &response.capabilities)
}

#[cfg(feature = "signer")]
fn encode_info_response(out: &mut Vec<u8>, response: &response::Info) -> Result<(), Error> {
    response.validate()?;
    write_string(out, &response.vendor)?;
    write_string(out, &response.model)?;
    write_version(out, &response.version)?;
    write_capabilities(out, &response.capabilities)?;
    write_state(out, response.state)?;
    write_networks(out, &response.networks)?;
    out.extend_from_slice(&response.max_message.to_be_bytes());
    out.push(response.max_alias);
    write_option(out, response.fingerprint.as_ref(), |out, fingerprint| {
        out.extend_from_slice(&fingerprint.0);
        Ok(())
    })
}

#[cfg(feature = "signer")]
fn encode_registration_response(
    out: &mut Vec<u8>,
    response: &response::Registration,
) -> Result<(), Error> {
    write_descriptor_alias(out, &response.descriptor_alias)?;
    write_bool(out, &response.registered)?;
    write_option(out, response.stored.as_ref(), write_bool)?;
    write_option(out, response.proof.as_ref(), |out, bytes| {
        write_bytes(out, bytes)
    })
}

#[cfg(feature = "signer")]
fn encode_address_uri_response(
    out: &mut Vec<u8>,
    response: &response::AddressUri,
) -> Result<(), Error> {
    write_string(out, &response.uri)
}

#[cfg(feature = "signer")]
fn encode_signed_response(out: &mut Vec<u8>, response: &response::Signed) -> Result<(), Error> {
    match response {
        response::Signed::Psbt(psbt) => encode_signed_psbt_response(out, psbt),
        response::Signed::Signatures(signatures) => {
            encode_signed_signatures_response(out, signatures)
        }
    }
}

#[cfg(feature = "signer")]
fn encode_signed_psbt_response(out: &mut Vec<u8>, psbt: &[u8]) -> Result<(), Error> {
    out.push(SignResponseKind::Psbt.value());
    write_bytes(out, psbt)
}

#[cfg(feature = "signer")]
fn encode_signed_signatures_response(
    out: &mut Vec<u8>,
    signatures: &[response::SignatureEntry],
) -> Result<(), Error> {
    sp::validate_entries(signatures)?;
    out.push(SignResponseKind::Signatures.value());
    write_vec(out, signatures, write_signature)
}

#[cfg(feature = "signer")]
fn encode_error_response(out: &mut Vec<u8>, response: &response::ErrorBody) -> Result<(), Error> {
    write_error_code(out, response.error)?;
    write_string(out, &response.message)
}

#[cfg(feature = "coordinator")]
fn write_descriptor(out: &mut Vec<u8>, descriptor: &request::Descriptor) -> Result<(), Error> {
    write_descriptor_alias(out, &descriptor.alias)?;
    write_option(out, descriptor.descriptor.as_ref(), write_descriptor_body)?;
    write_option(out, descriptor.proof.as_ref(), |out, bytes| {
        write_bytes(out, bytes)
    })
}

fn write_descriptor_alias(out: &mut Vec<u8>, alias: &String) -> Result<(), Error> {
    write_string_with_limit(out, alias, MAX_DESCRIPTOR_ALIAS)
}

#[cfg(feature = "coordinator")]
fn write_descriptor_body(out: &mut Vec<u8>, body: &request::DescriptorBody) -> Result<(), Error> {
    out.push(body.value());
    match body {
        request::DescriptorBody::Bip380(value) => write_string(out, value),
        request::DescriptorBody::Bip388 { keys, policy } => {
            write_vec(out, keys, write_string)?;
            write_string(out, policy)
        }
        request::DescriptorBody::SpKeys(keys) => write_sp_keys(out, keys),
    }
}

#[cfg(feature = "coordinator")]
fn write_sp_keys(out: &mut Vec<u8>, keys: &request::SpKeys) -> Result<(), Error> {
    out.extend_from_slice(&keys.fingerprint.0);
    write_path(out, &keys.spend_path)?;
    let (path, key) = match &keys.scan {
        request::Scan::Path(path) => (Some(path), None),
        request::Scan::Key(key) => (None, Some(key)),
    };
    write_option(out, path, write_path)?;
    write_option(out, key, |out, key| {
        out.extend_from_slice(&key.0);
        Ok(())
    })
}

#[cfg(feature = "signer")]
fn write_signature(out: &mut Vec<u8>, entry: &response::SignatureEntry) -> Result<(), Error> {
    entry.validate()?;
    let mut fields = Vec::new();
    match entry {
        response::SignatureEntry::Ecdsa { .. } => write_ecdsa_signature(&mut fields, entry),
        response::SignatureEntry::TapKey { .. } => write_tap_key_signature(&mut fields, entry),
        response::SignatureEntry::TapScript { .. } => {
            write_tap_script_signature(&mut fields, entry)
        }
        response::SignatureEntry::MusigPubNonce { .. } => write_musig_pub_nonce(&mut fields, entry),
        response::SignatureEntry::MusigPartialSig { .. } => {
            write_musig_partial_sig(&mut fields, entry)
        }
        response::SignatureEntry::SpEcdhShare { .. } => write_sp_ecdh_share(&mut fields, entry),
        response::SignatureEntry::SpDleqProof { .. } => write_sp_dleq_proof(&mut fields, entry),
        response::SignatureEntry::Shrincs { .. } => write_shrincs_signature(&mut fields, entry),
        response::SignatureEntry::Unknown { .. } => write_unknown_signature(&mut fields, entry),
    }?;
    let input_index = entry.input_index().unwrap_or(sp::GLOBAL_INPUT_INDEX);
    out.extend_from_slice(&input_index.to_be_bytes());
    out.push(entry.value());
    write_bytes(out, &fields)
}

#[cfg(feature = "signer")]
fn write_ecdsa_signature(out: &mut Vec<u8>, entry: &response::SignatureEntry) -> Result<(), Error> {
    let response::SignatureEntry::Ecdsa {
        public_key,
        signature,
        ..
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    out.extend_from_slice(&public_key.0);
    write_bytes(out, signature)
}

#[cfg(feature = "signer")]
fn write_tap_key_signature(
    out: &mut Vec<u8>,
    entry: &response::SignatureEntry,
) -> Result<(), Error> {
    let response::SignatureEntry::TapKey { signature, .. } = entry else {
        return Err(Error::Unreachable);
    };
    write_bytes(out, signature)
}

#[cfg(feature = "signer")]
fn write_tap_script_signature(
    out: &mut Vec<u8>,
    entry: &response::SignatureEntry,
) -> Result<(), Error> {
    let response::SignatureEntry::TapScript {
        xonly_public_key,
        tap_leaf_hash,
        signature,
        ..
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    out.extend_from_slice(xonly_public_key);
    out.extend_from_slice(tap_leaf_hash);
    write_bytes(out, signature)
}

#[cfg(feature = "signer")]
fn write_musig_pub_nonce(out: &mut Vec<u8>, entry: &response::SignatureEntry) -> Result<(), Error> {
    let response::SignatureEntry::MusigPubNonce {
        participant,
        aggregate,
        leaf_hash,
        nonce,
        ..
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    write_musig_slot(out, participant, aggregate, leaf_hash.as_ref())?;
    out.extend_from_slice(nonce);
    Ok(())
}

#[cfg(feature = "signer")]
fn write_musig_partial_sig(
    out: &mut Vec<u8>,
    entry: &response::SignatureEntry,
) -> Result<(), Error> {
    let response::SignatureEntry::MusigPartialSig {
        participant,
        aggregate,
        leaf_hash,
        signature,
        ..
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    write_musig_slot(out, participant, aggregate, leaf_hash.as_ref())?;
    out.extend_from_slice(signature);
    Ok(())
}

#[cfg(feature = "signer")]
fn write_musig_slot(
    out: &mut Vec<u8>,
    participant: &PublicKey,
    aggregate: &PublicKey,
    leaf_hash: Option<&[u8; TAP_LEAF_HASH_LEN]>,
) -> Result<(), Error> {
    out.extend_from_slice(&participant.0);
    out.extend_from_slice(&aggregate.0);
    write_option(out, leaf_hash, |out, hash| {
        out.extend_from_slice(hash);
        Ok(())
    })
}

#[cfg(feature = "signer")]
fn write_sp_ecdh_share(out: &mut Vec<u8>, entry: &response::SignatureEntry) -> Result<(), Error> {
    let response::SignatureEntry::SpEcdhShare {
        scope,
        scan_key,
        share,
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    write_sp_scope(out, scope)?;
    out.extend_from_slice(&scan_key.0);
    out.extend_from_slice(&share.0);
    Ok(())
}

#[cfg(feature = "signer")]
fn write_sp_dleq_proof(out: &mut Vec<u8>, entry: &response::SignatureEntry) -> Result<(), Error> {
    let response::SignatureEntry::SpDleqProof {
        scope,
        scan_key,
        proof,
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    write_sp_scope(out, scope)?;
    out.extend_from_slice(&scan_key.0);
    out.extend_from_slice(proof);
    Ok(())
}

#[cfg(feature = "signer")]
fn write_shrincs_signature(
    out: &mut Vec<u8>,
    entry: &response::SignatureEntry,
) -> Result<(), Error> {
    let response::SignatureEntry::Shrincs {
        key,
        tap_leaf_hash,
        signature,
        ..
    } = entry
    else {
        return Err(Error::Unreachable);
    };
    write_shrincs_key(out, key)?;
    out.extend_from_slice(tap_leaf_hash);
    write_bytes(out, signature)
}

#[cfg(feature = "signer")]
fn write_sp_scope(out: &mut Vec<u8>, scope: &response::SpScope) -> Result<(), Error> {
    write_bool(out, &(*scope == response::SpScope::Global))
}

// The decoder reads a defined kind as its own variant and the reserved 0x00 is never
// sent, so neither may hide behind `Unknown`.
#[cfg(feature = "signer")]
fn write_unknown_signature(
    out: &mut Vec<u8>,
    entry: &response::SignatureEntry,
) -> Result<(), Error> {
    let response::SignatureEntry::Unknown { kind, fields, .. } = entry else {
        return Err(Error::Unreachable);
    };
    if *kind == 0x00
        || response::SignatureKind::from(*kind) != response::SignatureKind::Unknown(*kind)
    {
        return Err(Error::DefinedSignatureKind(*kind));
    }
    out.extend_from_slice(fields);
    Ok(())
}

#[cfg(feature = "coordinator")]
fn write_path(out: &mut Vec<u8>, path: &DerivationPath) -> Result<(), Error> {
    let count = u8::try_from(path.0.len()).map_err(|_| Error::PathTooLong(path.0.len()))?;
    out.push(count);
    for child in &path.0 {
        out.extend_from_slice(&child.to_be_bytes());
    }
    Ok(())
}

#[cfg(feature = "signer")]
fn write_extended_key(out: &mut Vec<u8>, key: &ExtendedKey) -> Result<(), Error> {
    out.extend_from_slice(&key.0);
    Ok(())
}

fn write_shrincs_key(out: &mut Vec<u8>, key: &ShrincsKey) -> Result<(), Error> {
    write_array(out, &key.0)
}

#[cfg(feature = "signer")]
fn write_version(out: &mut Vec<u8>, version: &response::FirmwareVersion) -> Result<(), Error> {
    out.extend_from_slice(&version.major.to_be_bytes());
    out.extend_from_slice(&version.minor.to_be_bytes());
    out.extend_from_slice(&version.patch.to_be_bytes());
    write_release_flag(out, version.flag)
}

// The decoder reads a defined channel as its own variant, so none may hide behind
// `Unknown`.
#[cfg(feature = "signer")]
fn write_release_flag(out: &mut Vec<u8>, flag: response::ReleaseFlag) -> Result<(), Error> {
    if let response::ReleaseFlag::Unknown { channel, number } = flag {
        if response::ReleaseFlag::try_from([channel, number]) != Ok(flag) {
            return Err(Error::DefinedReleaseFlag(channel));
        }
    }
    out.extend_from_slice(&flag.bytes());
    Ok(())
}

#[cfg(feature = "signer")]
fn write_capabilities(
    out: &mut Vec<u8>,
    capabilities: &response::Capabilities,
) -> Result<(), Error> {
    if capabilities.0 & !response::Capabilities::DEFINED != 0 {
        return Err(Error::ReservedCapabilityBits(capabilities.0));
    }
    out.extend_from_slice(&capabilities.0.to_be_bytes());
    Ok(())
}

// The decoder reads a defined state as its own variant, so none may hide behind
// `Unknown`.
#[cfg(feature = "signer")]
fn write_state(out: &mut Vec<u8>, state: response::State) -> Result<(), Error> {
    if let response::State::Unknown(value) = state {
        if response::State::from(value) != response::State::Unknown(value) {
            return Err(Error::DefinedState(value));
        }
    }
    out.push(state.value());
    Ok(())
}

#[cfg(feature = "signer")]
fn write_networks(out: &mut Vec<u8>, networks: &response::Networks) -> Result<(), Error> {
    if networks.0 & !NETWORKS_MASK != 0 {
        return Err(Error::ReservedNetworkBits(networks.0));
    }
    out.push(networks.0);
    Ok(())
}

#[cfg(feature = "signer")]
fn write_error_code(out: &mut Vec<u8>, error: response::Error) -> Result<(), Error> {
    if let response::Error::Unknown(value) = error {
        if !(ERROR_CODE_FUTURE_MIN..=ERROR_CODE_FUTURE_MAX).contains(&value) {
            return Err(Error::ErrorCodeOutOfRange(value));
        }
    }
    out.push(error.value());
    Ok(())
}

fn write_option<T, F>(out: &mut Vec<u8>, item: Option<&T>, write: F) -> Result<(), Error>
where
    F: FnOnce(&mut Vec<u8>, &T) -> Result<(), Error>,
{
    match item {
        Some(item) => {
            out.push(1);
            write(out, item)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn write_vec<T, F>(out: &mut Vec<u8>, items: &[T], mut write: F) -> Result<(), Error>
where
    F: FnMut(&mut Vec<u8>, &T) -> Result<(), Error>,
{
    write_compact(out, items.len() as u64);
    for item in items {
        write(out, item)?;
    }
    Ok(())
}

fn write_bool(out: &mut Vec<u8>, value: &bool) -> Result<(), Error> {
    out.push(u8::from(*value));
    Ok(())
}

fn write_string(out: &mut Vec<u8>, s: &String) -> Result<(), Error> {
    write_string_with_limit(out, s, usize::MAX)
}

fn write_string_with_limit(out: &mut Vec<u8>, s: &String, max: usize) -> Result<(), Error> {
    if s.len() > max {
        return Err(Error::StringTooLong { len: s.len(), max });
    }
    if s.as_bytes().contains(&0) {
        return Err(Error::StringNul);
    }
    write_bytes(out, s.as_bytes())
}

fn write_array<const N: usize>(out: &mut Vec<u8>, bytes: &[u8; N]) -> Result<(), Error> {
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    write_compact(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_compact(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}
