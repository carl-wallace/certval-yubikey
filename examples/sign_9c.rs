//! LOCAL EXPERIMENT, do not commit. Signs a file with the key in the YubiKey's Digital Signature slot
//! (9C) and writes the SignedData (DER).
//!
//! ```sh
//! CERTVAL_YUBIKEY_PIN=123456 CERTVAL_YUBIKEY_SERIAL=... cargo run --example sign_9c -- <in> <out.p7m>
//! ```

use std::sync::Arc;

use certval_cms::{signer_identifier, CmsEnvironment, SignedDataBuilder, Signer};
use certval_yubikey::{YubiKeyCard, YubiKeyIdentities};
use der::Encode;
use yubikey::piv::SlotId;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, input, output] = args.as_slice() else {
        panic!("usage: sign_9c <in> <out.p7m>");
    };
    let pin = std::env::var("CERTVAL_YUBIKEY_PIN").expect("CERTVAL_YUBIKEY_PIN");
    let serial = std::env::var("CERTVAL_YUBIKEY_SERIAL")
        .ok()
        .map(|s| s.parse().expect("a serial number"));
    let content = std::fs::read(input).expect("the input file");

    let card = Arc::new(YubiKeyCard::open(serial, pin.as_bytes()).expect("the YubiKey opens"));
    let cert = card
        .certificates()
        .find(|(slot, _)| *slot == SlotId::Signature)
        .map(|(_, cert)| cert.clone())
        .expect("a certificate in the Digital Signature slot (9C)");
    println!(
        "9C: {} ({})",
        cert.tbs_certificate().subject(),
        cert.tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .oid
    );

    // The builder hashes the content and the signed attributes through certval.
    let mut pe = certval::PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let mut env = CmsEnvironment::new();
    env.set_pki_environment(Arc::new(pe));
    env.add_signing_credential_source(YubiKeyIdentities::new(card));
    let sid = signer_identifier(&cert).expect("a signer identifier");
    let signed = SignedDataBuilder::new(&content)
        .add_signer(Signer::by_identifier(sid))
        .build(&env)
        .expect("the card signs");
    std::fs::write(output, signed.content_info.to_der().expect("DER")).expect("the output file");
    println!("wrote {output}");
}
