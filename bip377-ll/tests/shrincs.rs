mod common;

use bip377_ll::{
    Invalid, Message, MessageType, Request, RequestId, Response, decode, encode, encode_request,
    encode_response, reader, request, response, shrincs,
    types::{DerivationPath, Fingerprint, ShrincsKey},
};

use common::bip380;

const ID: RequestId = RequestId([0x12, 0x34]);

fn issuance() -> request::IssueShrincsKeys {
    request::IssueShrincsKeys {
        descriptor: None,
        derivation_path: DerivationPath(vec![0x8000_0057, 0x8000_0000, 0x8000_0000, 2]),
        leg: 0,
        start: 4,
        end: Some(5),
    }
}

fn keys(count: usize) -> Vec<ShrincsKey> {
    (0..count)
        .map(|index| ShrincsKey([index as u8; 48]))
        .collect()
}

fn request(body: request::Body) -> Request {
    Request { id: ID, body }
}

fn response(body: response::Body) -> Response {
    Response { id: ID, body }
}

// Build malformed bodies independently of the validating encoder.
fn raw_issuance(body: &request::IssueShrincsKeys) -> Vec<u8> {
    let mut bytes = b"BIP377\x01\x08\x12\x34".to_vec();
    // DESCRIPTOR, absent in every issuance built here
    bytes.push(0);
    bytes.push(body.derivation_path.0.len() as u8);
    for child in &body.derivation_path.0 {
        bytes.extend_from_slice(&child.to_be_bytes());
    }
    bytes.extend_from_slice(&body.leg.to_be_bytes());
    bytes.extend_from_slice(&body.start.to_be_bytes());
    match body.end {
        Some(end) => {
            bytes.push(1);
            bytes.extend_from_slice(&end.to_be_bytes());
        }
        None => bytes.push(0),
    }
    bytes
}

fn raw_issued(keys: &[ShrincsKey]) -> Vec<u8> {
    let mut bytes = b"BIP377\x01\x88\x12\x34".to_vec();
    bytes.push(keys.len() as u8);
    for key in keys {
        bytes.extend_from_slice(&key.0);
    }
    bytes
}

#[test]
fn issuance_messages_round_trip_every_field() {
    for (leg, end) in [(0, Some(5)), (1, Some(5)), (0, None)] {
        let mut body = issuance();
        body.leg = leg;
        body.end = end;
        let request = request(request::Body::IssueShrincsKeys(body.clone()));
        let bytes = encode_request(&request).unwrap();
        assert_eq!(bytes, raw_issuance(&body));
        assert_eq!(bytes[6..10], [1, 0x08, 0x12, 0x34]);
        assert_eq!(decode(&bytes).unwrap(), Message::Request(request));
    }

    let mut body = issuance();
    body.descriptor = Some(request::Descriptor {
        alias: "main".to_string(),
        descriptor: Some(bip380()),
        proof: Some(vec![0x5a; 4]),
    });
    let request = request(request::Body::IssueShrincsKeys(body));
    assert_eq!(
        decode(&encode_request(&request).unwrap()).unwrap(),
        Message::Request(request)
    );

    let body = response::ShrincsKeysIssued { keys: keys(2) };
    let response = response(response::Body::ShrincsKeysIssued(body.clone()));
    let bytes = encode_response(&response).unwrap();
    assert_eq!(bytes, raw_issued(&body.keys));
    assert_eq!(bytes[6..10], [1, 0x88, 0x12, 0x34]);
    assert_eq!(decode(&bytes).unwrap(), Message::Response(response));
}

#[test]
fn issuance_rejects_invalid_presence_bytes() {
    let raw = raw_issuance(&issuance());
    let end_presence = raw.len() - 5;
    for offset in [10, end_presence] {
        let mut bytes = raw.clone();
        bytes[offset] = 0x02;
        assert_eq!(
            decode(&bytes),
            Err(decode::Error::Read(reader::Error::InvalidPresence(0x02)))
        );
    }
}

#[test]
fn issuance_accepts_any_ordered_range_and_non_zero_key_count() {
    for (start, end) in [
        (0, Some(0)),
        (u32::MAX, Some(u32::MAX)),
        (u32::MAX, None),
        (0, Some(u32::MAX)),
    ] {
        let mut body = issuance();
        body.start = start;
        body.end = end;
        let request = request(request::Body::IssueShrincsKeys(body));
        assert_eq!(
            decode(&encode_request(&request).unwrap()).unwrap(),
            Message::Request(request)
        );
    }

    for count in [1, 3, 256] {
        let response = response(response::Body::ShrincsKeysIssued(
            response::ShrincsKeysIssued { keys: keys(count) },
        ));
        assert_eq!(
            decode(&encode_response(&response).unwrap()).unwrap(),
            Message::Response(response)
        );
    }
}

#[test]
fn issuance_rejects_a_reversed_range_in_both_directions() {
    let mut body = issuance();
    body.start = 6;
    assert_eq!(
        decode(&raw_issuance(&body)),
        Err(decode::Error::Invalid(Invalid::ReversedChildRange))
    );
    assert_eq!(
        encode_request(&request(request::Body::IssueShrincsKeys(body))),
        Err(encode::Error::Invalid(Invalid::ReversedChildRange))
    );
}

#[test]
fn issuance_rejects_empty_keys_in_both_directions() {
    assert_eq!(
        decode(&raw_issued(&[])),
        Err(decode::Error::Invalid(Invalid::EmptyShrincsKeys))
    );
    assert_eq!(
        encode_response(&response(response::Body::ShrincsKeysIssued(
            response::ShrincsKeysIssued { keys: Vec::new() },
        ))),
        Err(encode::Error::Invalid(Invalid::EmptyShrincsKeys))
    );
}

#[test]
fn issuance_rejects_every_truncation() {
    let messages = [
        encode_request(&request(request::Body::IssueShrincsKeys(issuance()))).unwrap(),
        encode_response(&response(response::Body::ShrincsKeysIssued(
            response::ShrincsKeysIssued { keys: keys(2) },
        )))
        .unwrap(),
    ];
    for message in messages {
        for end in 0..message.len() {
            assert!(
                decode(&message[..end]).is_err(),
                "accepted truncation at {end}"
            );
        }
    }
    assert_eq!(MessageType::ShrincsKeyIssuance.value(), 0x08);
}

#[test]
fn issuance_validation_errors_have_their_own_codes() {
    for (error, code) in [
        (Invalid::ReversedChildRange, 513),
        (Invalid::EmptyShrincsKeys, 514),
    ] {
        assert_eq!(error.info().code, code);
        assert_eq!(encode::Error::Invalid(error).info(), error.info());
        assert_eq!(decode::Error::Invalid(error).info(), error.info());
        assert!(error.info().message.ends_with('\0'));
    }
}

fn signature(first: u8, len: usize, last: u8) -> Vec<u8> {
    let mut signature = vec![0x01; len];
    if let Some(byte) = signature.last_mut() {
        *byte = last;
    }
    if let Some(byte) = signature.first_mut() {
        *byte = first;
    }
    signature
}

fn signed(signature: Vec<u8>) -> Response {
    response(response::Body::Signed(response::Signed::Signatures(vec![
        response::SignatureEntry::Shrincs {
            input_index: 1,
            key: ShrincsKey([0x15; 48]),
            tap_leaf_hash: [0x16; 32],
            signature,
        },
    ])))
}

fn compact(bytes: &mut Vec<u8>, len: usize) {
    match u8::try_from(len) {
        Ok(len) if len < 0xfd => bytes.push(len),
        _ => {
            bytes.push(0xfd);
            bytes.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
        }
    }
}

// Build malformed entries independently of the validating encoder.
fn raw_signed(signature: &[u8]) -> Vec<u8> {
    let mut fields = [0x15; 48].to_vec();
    fields.extend_from_slice(&[0x16; 32]);
    compact(&mut fields, signature.len());
    fields.extend_from_slice(signature);
    // KIND signatures, then one SIG_ENTRY for input 1 of SIG_KIND 0x08
    let mut bytes = b"BIP377\x01\x85\x12\x34\x02\x01\x00\x00\x00\x01\x08".to_vec();
    compact(&mut bytes, fields.len());
    bytes.extend_from_slice(&fields);
    bytes
}

#[test]
fn shrincs_signature_length_follows_its_first_byte() {
    for (first, len) in [
        (0xff, 5777),
        (0xfe, 548),
        (0xf7, 660),
        (0xf6, 677),
        (0xc0, 1547),
        (0xbf, 1563),
        (0x00, 4619),
    ] {
        assert_eq!(shrincs::signature_len(first), len, "{first:#x}");
    }
}

#[test]
fn shrincs_signatures_round_trip_with_and_without_a_hash_type() {
    for (first, len) in [(0xff, 5777), (0xfe, 548), (0xbf, 1563), (0x00, 4619)] {
        for (len, last) in [(len, 0x00), (len + 1, 0x01), (len + 1, 0x83)] {
            let signature = signature(first, len, last);
            let response = signed(signature.clone());
            let bytes = encode_response(&response).unwrap();
            assert_eq!(bytes, raw_signed(&signature));
            assert_eq!(decode(&bytes).unwrap(), Message::Response(response));
        }
    }
}

#[test]
fn shrincs_signatures_of_another_length_are_rejected_in_both_directions() {
    for signature in [
        vec![],
        signature(0xfe, 547, 0x01),
        signature(0xfe, 549, 0x00),
        signature(0xfe, 550, 0x01),
        signature(0xff, 5776, 0x01),
        signature(0xff, 5778, 0x00),
        signature(0xff, 5779, 0x01),
        signature(0x00, 548, 0x01),
    ] {
        let error = Invalid::ShrincsSignatureLength(signature.len());
        assert_eq!(
            decode(&raw_signed(&signature)),
            Err(decode::Error::Invalid(error))
        );
        assert_eq!(
            encode_response(&signed(signature)),
            Err(encode::Error::Invalid(error))
        );
    }
}

#[test]
fn shrincs_signature_validation_error_has_its_own_code() {
    let error = Invalid::ShrincsSignatureLength(0);
    assert_eq!(error.info().code, 515);
    assert_eq!(encode::Error::Invalid(error).info(), error.info());
    assert_eq!(decode::Error::Invalid(error).info(), error.info());
    assert!(error.info().message.ends_with('\0'));
}

fn verification(shrincs_keys: Option<Vec<request::ShrincsKeyEntry>>) -> Request {
    request(request::Body::VerifyAddress(request::VerifyAddress {
        descriptor_alias: "main".to_string(),
        derivation_path: DerivationPath(vec![0, 5]),
        address: None,
        descriptor: None,
        proof: None,
        shrincs_keys,
    }))
}

fn entries() -> Vec<request::ShrincsKeyEntry> {
    vec![
        request::ShrincsKeyEntry {
            fingerprint: Fingerprint([1, 2, 3, 4]),
            derivation_path: DerivationPath(vec![0x8000_0057, 2, 0, 5]),
            key: ShrincsKey([0x15; 48]),
        },
        request::ShrincsKeyEntry {
            fingerprint: Fingerprint([5, 6, 7, 8]),
            derivation_path: DerivationPath(vec![]),
            key: ShrincsKey([0x16; 48]),
        },
    ]
}

// alias "main", DERIV 0/5, then ADDRESS, DESCRIPTOR and POR absent
fn raw_verification(version: u8) -> Vec<u8> {
    let mut bytes = b"BIP377".to_vec();
    bytes.extend_from_slice(&[version, 0x04, 0x12, 0x34, 4]);
    bytes.extend_from_slice(b"main");
    bytes.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]);
    bytes
}

fn raw_entries(entries: &[request::ShrincsKeyEntry]) -> Vec<u8> {
    let mut bytes = vec![1, entries.len() as u8];
    for entry in entries {
        bytes.extend_from_slice(&entry.fingerprint.0);
        bytes.push(entry.derivation_path.0.len() as u8);
        for child in &entry.derivation_path.0 {
            bytes.extend_from_slice(&child.to_be_bytes());
        }
        bytes.extend_from_slice(&entry.key.0);
    }
    bytes
}

#[test]
fn shrincs_keys_round_trip_at_version_two() {
    for entries in [entries(), vec![]] {
        let request = verification(Some(entries.clone()));
        let bytes = encode_request(&request).unwrap();
        assert_eq!(bytes, [raw_verification(2), raw_entries(&entries)].concat());
        assert_eq!(decode(&bytes).unwrap(), Message::Request(request));
    }
}

#[test]
fn verification_without_shrincs_keys_stays_version_one() {
    let request = verification(None);
    let bytes = encode_request(&request).unwrap();
    assert_eq!(bytes, raw_verification(1));
    assert_eq!(decode(&bytes).unwrap(), Message::Request(request));
}

#[test]
fn version_one_has_no_shrincs_keys() {
    let bytes = [raw_verification(1), raw_entries(&entries())].concat();
    assert_eq!(
        decode(&bytes).unwrap(),
        Message::Request(verification(None))
    );
}

#[test]
fn version_two_reads_shrincs_keys_absent_or_followed_by_newer_fields() {
    let bytes = [raw_verification(2), vec![0]].concat();
    assert_eq!(
        decode(&bytes).unwrap(),
        Message::Request(verification(None))
    );
    let bytes = [raw_verification(3), raw_entries(&entries()), vec![0xaa]].concat();
    assert_eq!(
        decode(&bytes).unwrap(),
        Message::Request(verification(Some(entries())))
    );
}

#[test]
fn version_two_rejects_missing_or_invalid_shrincs_keys() {
    assert_eq!(
        decode(&raw_verification(2)),
        Err(decode::Error::Read(reader::Error::Truncated))
    );
    assert_eq!(
        decode(&[raw_verification(2), vec![2]].concat()),
        Err(decode::Error::Read(reader::Error::InvalidPresence(2)))
    );
    let bytes = [raw_verification(2), raw_entries(&entries())].concat();
    for end in raw_verification(2).len()..bytes.len() {
        assert!(
            decode(&bytes[..end]).is_err(),
            "accepted truncation at {end}"
        );
    }
}
