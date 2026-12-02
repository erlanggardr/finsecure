from asn1crypto import cms, x509

def build_detached_cms(document_digest, certificate_der, sign_bytes):
    certificate = x509.Certificate.load(certificate_der)
    attributes = cms.CMSAttributes([
        {"type": "content_type", "values": ["data"]},
        {"type": "message_digest", "values": [document_digest]},
    ])

    signer_info = {
        "version": "v1",
        "sid": {
            "issuer_and_serial_number": {
                "issuer": certificate.issuer,
                "serial_number": certificate.serial_number,
            },
        },
        "digest_algorithm": {"algorithm": "sha256"},
        "signature_algorithm": {"algorithm": "sha256_rsa"},
        "signed_attrs": attributes,
        "signature": sign_bytes(attributes.dump()),
    }

    signed_data = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data"},
        "certificates": [certificate],
        "signer_infos": [signer_info],
    })

    return cms.ContentInfo({
        "content_type": "signed_data",
        "content": signed_data,
    }).dump()
