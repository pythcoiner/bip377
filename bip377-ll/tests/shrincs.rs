mod common;

use bip377_ll::{
    Invalid, Message, MessageType, Request, RequestId, Response, decode, encode, encode_request,
    encode_response, reader, request, response,
    types::{DerivationPath, ShrincsKey},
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
