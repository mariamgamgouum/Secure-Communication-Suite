"""Unit tests for securecomm.authentication.cert_auth (certificates and challenge-response login)."""

import dataclasses
import time

import pytest

from securecomm.authentication.cert_auth import (
    AuthenticationError,
    Authenticator,
    Certificate,
    CertificateAuthority,
    generate_keypair,
    sign,
    sign_challenge,
    verify_certificate,
    verify_signature,
)
from securecomm.public_key import rsa_cipher

CA_NAME = "Unit CA"


@pytest.fixture(scope="module")
def ca():
    return CertificateAuthority(CA_NAME)


@pytest.fixture(scope="module")
def alice():
    return generate_keypair()


@pytest.fixture(scope="module")
def alice_cert(ca, alice):
    return ca.issue_certificate("alice", alice[1])


@pytest.fixture
def auth(ca):
    return Authenticator(ca.public_key_pem, CA_NAME)


# --- signatures -----------------------------------------------------------------


def test_signatures_are_public_key_module_signatures(alice):
    signature = sign(alice[0], b"data")
    assert rsa_cipher.verify(alice[1], b"data", signature)
    assert verify_signature(alice[1], b"data", signature)


def test_verify_signature_rejects_edits(alice):
    signature = sign(alice[0], b"data")
    assert not verify_signature(alice[1], b"date", signature)
    assert not verify_signature(alice[1], b"data", signature[:-1] + bytes([signature[-1] ^ 1]))


def test_verify_signature_returns_false_for_a_bad_key():
    assert not verify_signature(b"not a key", b"data", b"sig")


# --- certificates ------------------------------------------------------------------


def test_issued_certificate_verifies(ca, alice_cert):
    verify_certificate(alice_cert, ca.public_key_pem, CA_NAME)


def test_certificate_survives_json_round_trip(ca, alice_cert):
    copy = Certificate.from_json(alice_cert.to_json())
    assert copy == alice_cert
    verify_certificate(copy, ca.public_key_pem, CA_NAME)


@pytest.mark.parametrize("field, value", [("subject", "mallory"), ("not_after", 2**40), ("public_key_pem", "x")])
def test_edited_certificate_fails(ca, alice_cert, field, value):
    forged = dataclasses.replace(alice_cert, **{field: value})
    with pytest.raises(AuthenticationError, match="bad CA signature"):
        verify_certificate(forged, ca.public_key_pem, CA_NAME)


def test_certificate_from_wrong_issuer_name(ca, alice_cert):
    with pytest.raises(AuthenticationError, match="unknown issuer"):
        verify_certificate(alice_cert, ca.public_key_pem, "Other CA")


def test_expired_certificate(ca, alice_cert):
    with pytest.raises(AuthenticationError, match="expired"):
        verify_certificate(alice_cert, ca.public_key_pem, CA_NAME, now=alice_cert.not_after + 1)


def test_revoked_certificate(ca, alice_cert):
    with pytest.raises(AuthenticationError, match="revoked"):
        verify_certificate(alice_cert, ca.public_key_pem, CA_NAME, revoked={alice_cert.serial})


def test_malformed_certificate_json():
    with pytest.raises(AuthenticationError):
        Certificate.from_json("{not json")


def test_ca_key_export_and_load(ca, alice_cert):
    loaded = CertificateAuthority.load(CA_NAME, ca.export_private_key("pw"), "pw")
    assert loaded.public_key_pem == ca.public_key_pem


# --- challenge-response login -------------------------------------------------------------


def test_login_succeeds_with_the_right_key(auth, alice, alice_cert):
    challenge = auth.start_login(alice_cert.to_json())
    assert auth.finish_login(challenge, sign_challenge(alice[0], challenge)) == "alice"


def test_login_fails_with_another_key(auth, alice_cert):
    other_private, _ = generate_keypair()
    challenge = auth.start_login(alice_cert.to_json())
    with pytest.raises(AuthenticationError, match="does not match"):
        auth.finish_login(challenge, sign_challenge(other_private, challenge))


def test_challenge_can_be_used_once(auth, alice, alice_cert):
    challenge = auth.start_login(alice_cert.to_json())
    signature = sign_challenge(alice[0], challenge)
    auth.finish_login(challenge, signature)
    with pytest.raises(AuthenticationError, match="already used"):
        auth.finish_login(challenge, signature)


def test_challenge_expires(auth, alice, alice_cert, monkeypatch):
    challenge = auth.start_login(alice_cert.to_json())
    later = time.monotonic() + 3600
    monkeypatch.setattr(time, "monotonic", lambda: later)
    with pytest.raises(AuthenticationError, match="expired"):
        auth.finish_login(challenge, sign_challenge(alice[0], challenge))


def test_plain_signature_is_not_a_login_signature(auth, alice, alice_cert):
    """The challenge is signed with a context prefix, so a signature made for other data cannot log in."""
    challenge = auth.start_login(alice_cert.to_json())
    with pytest.raises(AuthenticationError):
        auth.finish_login(challenge, sign(alice[0], challenge))


def test_revoked_certificate_cannot_start_login(ca, alice_cert):
    auth = Authenticator(ca.public_key_pem, CA_NAME, revoked={alice_cert.serial})
    with pytest.raises(AuthenticationError, match="revoked"):
        auth.start_login(alice_cert.to_json())
