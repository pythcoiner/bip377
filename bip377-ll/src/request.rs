use alloc::{string::String, vec::Vec};

use crate::{
    Invalid, MessageType, SignResponseKind,
    types::{DerivationPath, Fingerprint, SecretKey, ShrincsKey},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    GetInfo,
    GetKeys(GetKeys),
    RegisterDescriptor(RegisterDescriptor),
    VerifyAddress(VerifyAddress),
    Sign(Sign),
    PrepareNonces(PrepareNonces),
    UnregisterDescriptor(UnregisterDescriptor),
    IssueShrincsKeys(IssueShrincsKeys),
}

impl Body {
    pub fn message_type(&self) -> MessageType {
        self.into()
    }
}

impl From<&Body> for MessageType {
    fn from(body: &Body) -> Self {
        match body {
            Body::GetInfo => Self::GetInfo,
            Body::GetKeys(_) => Self::GetKeys,
            Body::RegisterDescriptor(_) => Self::RegisterDescriptor,
            Body::VerifyAddress(_) => Self::AddressVerification,
            Body::Sign(_) => Self::Signing,
            Body::PrepareNonces(_) => Self::NoncePreparation,
            Body::UnregisterDescriptor(_) => Self::UnregisterDescriptor,
            Body::IssueShrincsKeys(_) => Self::ShrincsKeyIssuance,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetKeys {
    pub keys: Vec<DerivationPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterDescriptor {
    pub descriptor_alias: String,
    // NOTE: `descriptor` being None means it's a registration check
    pub descriptor: Option<DescriptorBody>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnregisterDescriptor {
    pub descriptor_alias: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyAddress {
    pub descriptor_alias: String,
    pub derivation_path: DerivationPath,
    pub address: Option<String>,
    pub descriptor: Option<DescriptorBody>,
    pub proof: Option<Vec<u8>>,
    // since v2
    pub shrincs_keys: Option<Vec<ShrincsKeyEntry>>,
}

/// A SHRINCS key the descriptor's derived SHRINCS key expressions resolve to at the
/// address, with its origin ending with the leg and the child index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrincsKeyEntry {
    pub fingerprint: Fingerprint,
    pub derivation_path: DerivationPath,
    pub key: ShrincsKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign {
    pub descriptors: Vec<Descriptor>,
    /// A serialized PSBT v0 or v2, carried without being parsed.
    pub psbt: Vec<u8>,
    pub want_kind: Option<SignResponseKind>,
    /// When true, a `Signed::Psbt` answer may leave out fields of `psbt`.
    pub accept_trimmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    pub alias: String,
    pub descriptor: Option<DescriptorBody>,
    pub proof: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareNonces {
    /// Absent, the signer draws one and initializes a new session.
    pub session_id: Option<[u8; 4]>,
    /// When present, the signer refuses unless its session holding `session_id` has
    /// this reference, and never creates a new one.
    pub session_ref: Option<[u8; 4]>,
    pub descriptor: Option<Descriptor>,
    pub max_inputs: u32,
    pub derivation_path: DerivationPath,
    pub start: u32,
    /// Absent, only `start` is requested.
    pub end: Option<u32>,
}

impl PrepareNonces {
    pub fn validate(&self) -> Result<(), Invalid> {
        if self.session_id.is_none() && self.session_ref.is_some() {
            return Err(Invalid::SessionRefWithoutId);
        }
        if self.max_inputs == 0 {
            return Err(Invalid::ZeroMaxInputs);
        }
        if self.end.is_some_and(|end| self.start > end) {
            return Err(Invalid::ReversedExpressionRange);
        }
        Ok(())
    }
}

/// The key of child index `i` is the SHRINCS key at `derivation_path / leg / i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueShrincsKeys {
    pub descriptor: Option<Descriptor>,
    /// The origin of the SHRINCS key expression, from the master key.
    pub derivation_path: DerivationPath,
    pub leg: u32,
    pub start: u32,
    /// Absent, only `start` is requested.
    pub end: Option<u32>,
}

impl IssueShrincsKeys {
    pub fn validate(&self) -> Result<(), Invalid> {
        if self.end.is_some_and(|end| self.start > end) {
            return Err(Invalid::ReversedChildRange);
        }
        Ok(())
    }
}

wire_enum! {
    /// The `FORM` of a descriptor body.
    pub enum DescriptorForm {
        Bip380 = 0x01,
        Bip388 = 0x02,
        SpKeys = 0x03,
        _ => Err(crate::decode::Error::UnknownDescriptorForm),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorBody {
    Bip380(String),
    Bip388 { keys: Vec<String>, policy: String },
    SpKeys(SpKeys),
}

/// A silent payment account's BIP-352 keys. The spend key is always the signer's, so
/// only its path travels. The scan key is the signer's too, named by its path, or a
/// scan private key the signer does not hold. Either way the signer holds the scan
/// private key, rebuilds the account's BIP-392 `sp()` descriptor and applies labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpKeys {
    pub fingerprint: Fingerprint,
    pub spend_path: DerivationPath,
    pub scan: Scan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    Path(DerivationPath),
    /// A scan private key the signer does not hold. It reveals the account's incoming
    /// payments but cannot spend them.
    Key(SecretKey),
}

impl DescriptorBody {
    pub fn value(&self) -> u8 {
        match self {
            Self::Bip380(_) => DescriptorForm::Bip380.value(),
            Self::Bip388 { .. } => DescriptorForm::Bip388.value(),
            Self::SpKeys(_) => DescriptorForm::SpKeys.value(),
        }
    }
}
