//! Binary codec for BIP-377, plus the nonce cache described in `NONCE_CACHE.md` and
//! the BIP draft "SHRINCS keys and signatures in signing messages".
//!
//! The crate is `no_std` plus `alloc` and pulls no dependency without `serde`, so a
//! bare-metal signer can vendor it as-is. Enable `ffi` for the C binding; the
//! conversions to and from the `bitcoin` types live in the `bip377` crate.

// A field added after version 1 is appended at the end of its message body and
// carries a `// since vN` marker, so decoding stops cleanly at the end of the fields
// this parser knows and whatever follows belongs to a newer version.

// A `staticlib` needs a global allocator and a panic handler, which a library cannot
// supply, so the C consumer links this rlib from its own staticlib crate.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(any(feature = "coordinator", feature = "signer")))]
compile_error!("bip377-ll needs the `coordinator` feature, the `signer` feature or both");

const MAGIC: &[u8; 6] = b"BIP377";
const VERSION_1: u8 = 1;
/// Appends `shrincs_keys` to Address Verification.
const VERSION_2: u8 = 2;
const DIRECTION_RESPONSE: u8 = 0x80;
const DIRECTION_REQUEST: u8 = 0x0;
const STATUS_ERROR: u8 = 0x40;
const STATUS_OK: u8 = 0x0;
const TYPE_MASK: u8 = 0x3f;
pub const REQUEST_ID_LEN: usize = 2;
pub const MAX_DESCRIPTOR_ALIAS: usize = 32;

pub type ErrorCode = i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorInfo {
    pub code: ErrorCode,
    pub message: &'static str,
}

macro_rules! c_string {
    ($s:literal) => {
        concat!($s, "\0")
    };
}

macro_rules! error_info {
    ($code:literal, $message:literal) => {
        ErrorInfo {
            code: $code,
            message: c_string!($message),
        }
    };
}

/// The message carries a trailing nul so the C binding can hand out the same literal.
macro_rules! error_display {
    ($ty:ty) => {
        impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let message = self.info().message;
                f.write_str(&message[..message.len() - 1])
            }
        }

        impl core::error::Error for $ty {}
    };
}

/// A one-byte wire field. Each value is written once, the conversions both ways follow.
/// Ending the list with `_ => Err(path)`, decoding an unknown value fails with that
/// `decode::Error` variant; ending it with `_ => Unknown`, it decodes to `Unknown(u8)`.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident = $value:expr,)+
            _ => Err($error:path) $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        $vis enum $name {
            $($(#[$variant_meta])* $variant = $value,)+
        }

        impl $name {
            pub fn value(self) -> u8 {
                self.into()
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                value as u8
            }
        }

        impl TryFrom<u8> for $name {
            type Error = $crate::decode::Error;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                $(if value == $value {
                    return Ok(Self::$variant);
                })+
                Err($error(value))
            }
        }
    };
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident = $value:expr,)+
            _ => Unknown $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $($(#[$variant_meta])* $variant,)+
            Unknown(u8),
        }

        impl $name {
            pub fn value(self) -> u8 {
                self.into()
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)+
                    $name::Unknown(value) => value,
                }
            }
        }

        impl From<u8> for $name {
            fn from(value: u8) -> Self {
                $(if value == $value {
                    return Self::$variant;
                })+
                Self::Unknown(value)
            }
        }
    };
}

pub mod decode;
pub mod encode;
#[cfg(feature = "ffi")]
pub mod ffi;
pub mod reader;
pub mod request;
pub mod response;
pub mod shrincs;
pub mod sp;
pub mod types;

use alloc::{string::String, vec::Vec};

/// A protocol rule a message breaks, refused alike by the encoder and the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    DuplicateSpShare,
    DuplicateSpProof,
    MissingSpProof,
    MissingSpShare,
    MaxAliasTooLarge(u8),
    FingerprintWhenNotReady,
    NumberedStableRelease(u8),
    TaprootSignatureLength(usize),
    EcdsaSignatureLength(usize),
    ZeroMaxInputs,
    ReversedExpressionRange,
    SessionRefWithoutId,
    UnreadableRequestId,
    ReversedChildRange,
    EmptyShrincsKeys,
    ShrincsSignatureLength(usize),
}

impl Invalid {
    pub fn info(&self) -> ErrorInfo {
        match self {
            Self::DuplicateSpShare => {
                error_info!(500, "duplicate silent payment ECDH share for a scan key")
            }
            Self::DuplicateSpProof => {
                error_info!(501, "duplicate silent payment DLEQ proof for a scan key")
            }
            Self::MissingSpProof => {
                error_info!(502, "silent payment ECDH share without its DLEQ proof")
            }
            Self::MissingSpShare => {
                error_info!(503, "silent payment DLEQ proof without its ECDH share")
            }
            Self::MaxAliasTooLarge(_) => {
                error_info!(504, "maximum alias length exceeds the alias bound")
            }
            Self::FingerprintWhenNotReady => {
                error_info!(505, "fingerprint is present while the signer is not ready")
            }
            Self::NumberedStableRelease(_) => {
                error_info!(511, "stable release flag carries a pre-release number")
            }
            Self::TaprootSignatureLength(_) => {
                error_info!(506, "taproot signature is not 64 or 65 bytes")
            }
            Self::ZeroMaxInputs => error_info!(507, "nonce cache max inputs must be at least 1"),
            Self::ReversedExpressionRange => {
                error_info!(508, "key expression range start must not exceed its end")
            }
            Self::SessionRefWithoutId => {
                error_info!(509, "nonce cache session ref requires a session id")
            }
            Self::UnreadableRequestId => {
                error_info!(510, "unreadable request reply must use request id 0x0000")
            }
            Self::EcdsaSignatureLength(_) => {
                error_info!(512, "ECDSA signature exceeds 73 bytes")
            }
            Self::ReversedChildRange => {
                error_info!(513, "child index range start must not exceed its end")
            }
            Self::EmptyShrincsKeys => {
                error_info!(514, "SHRINCS key issuance response carries no key")
            }
            Self::ShrincsSignatureLength(_) => {
                error_info!(
                    515,
                    "SHRINCS signature length does not match its first byte"
                )
            }
        }
    }
}

error_display!(Invalid);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(pub [u8; REQUEST_ID_LEN]);

impl RequestId {
    /// The id of the reply to a request whose own id could not be read. A coordinator
    /// should not choose it.
    pub const UNREADABLE_REQUEST: Self = Self([0; REQUEST_ID_LEN]);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: RequestId,
    pub body: request::Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: RequestId,
    pub body: response::Body,
}

impl Response {
    /// The `MalformedRequest` error a signer answers to a request it cannot read far
    /// enough to know its `REQUEST_ID` or its `TYPE`.
    pub fn unreadable_request(message: String) -> Self {
        Self {
            id: RequestId::UNREADABLE_REQUEST,
            body: response::Body::Error(response::ErrorBody {
                message_type: MessageType::UnreadableRequest,
                error: response::Error::MalformedRequest,
                message,
            }),
        }
    }

    pub fn validate(&self) -> Result<(), Invalid> {
        if self.body.message_type() == MessageType::UnreadableRequest
            && self.id != RequestId::UNREADABLE_REQUEST
        {
            return Err(Invalid::UnreadableRequestId);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Request(Request),
    Response(Response),
}

wire_enum! {
    pub enum MessageType {
        /// Only in an error response to `RequestId::UNREADABLE_REQUEST`, see
        /// `Response::unreadable_request`.
        UnreadableRequest = 0x00,
        GetInfo = 0x01,
        GetKeys = 0x02,
        RegisterDescriptor = 0x03,
        AddressVerification = 0x04,
        Signing = 0x05,
        NoncePreparation = 0x06,
        UnregisterDescriptor = 0x07,
        ShrincsKeyIssuance = 0x08,
        _ => Err(decode::Error::UnknownMessageType),
    }
}

// Shared by both directions: a request asks for a kind, a response announces one.
wire_enum! {
    pub enum SignResponseKind {
        Psbt = 0x01,
        Signatures = 0x02,
        _ => Err(decode::Error::UnknownSignResponseKind),
    }
}

#[cfg(feature = "coordinator")]
pub fn encode_request(request: &Request) -> Result<Vec<u8>, encode::Error> {
    encode::encode_request(request)
}

#[cfg(feature = "signer")]
pub fn encode_response(response: &Response) -> Result<Vec<u8>, encode::Error> {
    encode::encode_response(response)
}

pub fn decode(bytes: &[u8]) -> Result<Message, decode::Error> {
    decode::decode(bytes)
}
