use rcgen::PublicKeyData;

use super::*;

const RSA_1024: &str = include_str!("../../testdata/dkim/rsa1024.b64");
const RSA_2048: &str = include_str!("../../testdata/dkim/rsa2048.b64");
/// RFC 8463 §A.2.
const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

fn codes(input: &str) -> Vec<FaultCode> {
    parse(input).faults.iter().map(|fault| fault.code).collect()
}

#[test]
fn an_rsa_key_reports_its_size() {
    let parsed = parse(&format!("v=DKIM1; k=rsa; h=sha256; t=s; p={RSA_2048}"));
    assert!(parsed.is_usable(), "{:?}", parsed.faults);
    assert_eq!(parsed.record.rsa_bits, Some(2048));
    assert_eq!(
        parsed.record.hash_algorithms,
        Some(vec!["sha256".to_owned()])
    );
    assert_eq!(parsed.record.flags, [KeyFlag::Strict]);
    assert_eq!(parse(&format!("p={RSA_1024}")).record.rsa_bits, Some(1024));
}

#[test]
fn a_key_split_across_strings_or_folded_with_spaces_still_decodes() {
    let (head, tail) = RSA_2048.split_at(200);
    let parsed = parse(&format!("v=DKIM1; p={head} {tail}"));
    assert!(parsed.is_usable(), "{:?}", parsed.faults);
    assert_eq!(parsed.record.rsa_bits, Some(2048));
}

#[test]
fn an_ed25519_key_is_32_bytes() {
    let parsed = parse(&format!("v=DKIM1; k=ed25519; p={ED25519}"));
    assert!(parsed.is_usable(), "{:?}", parsed.faults);
    assert_eq!(parsed.record.effective_key_type(), KeyType::Ed25519);
    assert_eq!(parsed.record.rsa_bits, None);
    assert_eq!(
        codes(&format!("k=ed25519; p={RSA_1024}")),
        [FaultCode::InvalidKey]
    );
}

#[test]
fn an_empty_p_is_a_revoked_key_not_a_fault() {
    let parsed = parse("v=DKIM1; p=");
    assert!(parsed.is_usable());
    assert!(parsed.record.is_revoked());
}

#[test]
fn testing_mode_is_the_y_flag() {
    assert!(
        parse(&format!("t=y:s; p={ED25519}; k=ed25519"))
            .record
            .is_testing()
    );
    assert!(!parse(&format!("t=s; p={RSA_1024}")).record.is_testing());
}

#[test]
fn every_fault_code() {
    for (input, code) in [
        (
            format!("k=rsa; v=DKIM1; p={RSA_1024}"),
            FaultCode::VersionNotFirst,
        ),
        (format!("v=DKIM2; p={RSA_1024}"), FaultCode::InvalidVersion),
        ("v=DKIM1; k=rsa".to_owned(), FaultCode::MissingTag),
        ("v=DKIM1; p=not*base64".to_owned(), FaultCode::InvalidBase64),
        ("v=DKIM1; p=Zm9vYmFy".to_owned(), FaultCode::InvalidKey),
        (
            format!("v=DKIM1; k=dsa; p={RSA_1024}"),
            FaultCode::UnknownKeyType,
        ),
        (
            format!("v=DKIM1; p={RSA_1024}; p="),
            FaultCode::DuplicateTag,
        ),
        (
            format!("v=DKIM1; junk; p={RSA_1024}"),
            FaultCode::MalformedTag,
        ),
    ] {
        let parsed = parse(&input);
        assert_eq!(codes(&input), [code], "{input}");
        assert!(!parsed.is_usable(), "{input}");
    }
}

#[test]
fn tag_names_are_case_sensitive_and_unknown_ones_are_ignored() {
    let parsed = parse(&format!("v=DKIM1; P=x; g=*; p={RSA_1024}"));
    assert_eq!(
        codes(&format!("v=DKIM1; P=x; g=*; p={RSA_1024}")),
        [FaultCode::UnknownTag, FaultCode::UnknownTag]
    );
    assert!(parsed.is_usable());
    assert_eq!(parsed.record.tags[1].name, "P");
}

#[test]
fn display_renders_the_tags_as_written() {
    assert_eq!(
        parse("v=DKIM1 ;k=ed25519;  p=").record.to_string(),
        "v=DKIM1; k=ed25519; p="
    );
}

#[test]
fn the_wrong_case_of_dkim1_is_out_of_spec_but_usable() {
    assert_eq!(codes("v=dkim1; p="), [FaultCode::NoncanonicalVersion]);
    assert!(parse("v=dkim1; p=").is_usable());
}

fn public_key_pem(base64: &str, line_ending: &str) -> String {
    let mut lines = vec!["-----BEGIN PUBLIC KEY-----"];
    lines.extend(
        base64
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap()),
    );
    lines.push("-----END PUBLIC KEY-----\n");
    lines.join(line_ending)
}

fn ed25519_spki() -> Vec<u8> {
    let mut spki = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".to_vec();
    spki.extend(key::decode_base64(ED25519).unwrap());
    spki
}

#[test]
fn an_rsa_record_is_its_pem_body_on_one_line() {
    for rsa in [RSA_1024, RSA_2048].map(str::trim) {
        let expected = format!("v=DKIM1; k=rsa; p={rsa}");
        for line_ending in ["\n", "\r\n"] {
            let pem = public_key_pem(rsa, line_ending);
            assert_eq!(key_record_from_pem(&pem).unwrap(), expected);
        }
        let der = key::decode_base64(rsa).unwrap();
        assert_eq!(key_record(&der).unwrap(), expected);
        assert!(parse(&expected).faults.is_empty());
    }
}

#[test]
fn an_ed25519_record_holds_the_bare_key() {
    let expected = format!("v=DKIM1; k=ed25519; p={ED25519}");
    let spki = ed25519_spki();
    assert_eq!(key_record(&spki).unwrap(), expected);
    let pem = public_key_pem(&key::encode_base64(&spki), "\n");
    assert_eq!(key_record_from_pem(&pem).unwrap(), expected);
    assert!(parse(&expected).faults.is_empty());
}

#[test]
fn a_key_dkim_cannot_publish_is_refused() {
    let p256 = rcgen::KeyPair::generate()
        .unwrap()
        .subject_public_key_info();
    let pkcs1 = key::decode_base64(include_str!("../../testdata/dkim/rsa1024-pkcs1.b64")).unwrap();
    let rsa = key::decode_base64(RSA_1024).unwrap();
    let ed25519 = ed25519_spki();
    for der in [
        p256,
        pkcs1,
        [&rsa[..], &[0]].concat(),
        [&ed25519[..], &[0]].concat(),
        rsa[..rsa.len() - 1].to_vec(),
        ed25519[..ed25519.len() - 1].to_vec(),
        Vec::new(),
    ] {
        assert!(
            matches!(key_record(&der), Err(KeyRecordError::UnsupportedKey)),
            "{der:02x?}"
        );
    }
}

#[test]
fn pem_without_a_public_key_carries_the_decoders_error() {
    for pem in [
        "",
        "not pem",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ] {
        let error = key_record_from_pem(pem).unwrap_err();
        assert!(matches!(error, KeyRecordError::Pem(_)), "{pem}");
        assert!(
            std::error::Error::source(&error)
                .unwrap()
                .is::<rustls_pki_types::pem::Error>()
        );
    }
}

#[test]
fn a_key_of_unknown_type_is_not_judged() {
    let parsed = parse(&format!("v=DKIM1; k=dsa; p={RSA_1024}"));
    assert_eq!(
        codes(&format!("v=DKIM1; k=dsa; p={RSA_1024}")),
        [FaultCode::UnknownKeyType]
    );
    assert_eq!(parsed.record.rsa_bits, None);
}
