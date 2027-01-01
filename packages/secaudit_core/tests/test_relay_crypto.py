from secaudit_core.relay_crypto import (
    hash_relay_token,
    relay_signature_matches,
    sign_relay_body,
    unwrap_relay_host_secrets,
    unwrap_relay_secret,
    wrap_relay_host_secrets,
    wrap_relay_secret,
)


def test_relay_signature_roundtrip_and_reject():
    body = b'{"zone":"dmz-1"}'
    signature = sign_relay_body("signing-key", body)
    assert relay_signature_matches("signing-key", body, signature)
    assert not relay_signature_matches("signing-key", body, "00" * 32)
    assert not relay_signature_matches("other-key", body, signature)
    assert hash_relay_token("abc") != hash_relay_token("abd")


def test_relay_secret_wrap_roundtrip():
    wrapped = wrap_relay_secret("agent-key", "s3cret")
    assert wrapped != "s3cret"
    assert unwrap_relay_secret("agent-key", wrapped) == "s3cret"
    host = wrap_relay_host_secrets("agent-key", {"secret": "pw", "become_password": "sudo", "name": "h"})
    assert host["secret"] != "pw"
    opened = unwrap_relay_host_secrets("agent-key", host)
    assert opened["secret"] == "pw"
    assert opened["become_password"] == "sudo"
