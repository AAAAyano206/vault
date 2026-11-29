import pytest

from vaultkeeper import totp

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"


@pytest.mark.parametrize(
    "at,expected",
    [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924")],
)
def test_rfc6238_vectors_six_digits(at, expected):
    assert totp.code(SECRET, at=at) == expected


def test_normalize_and_reject():
    assert totp.normalize_secret("jbsw y3dp ehpk 3pxp") == "JBSWY3DPEHPK3PXP"
    with pytest.raises(totp.TotpError):
        totp.normalize_secret("这不是 base32")


def test_remaining_and_url():
    assert totp.remaining(at=0) == 30
    assert totp.remaining(at=29) == 1
    url = totp.otpauth_url("JBSWY3DPEHPK3PXP", "github", issuer="vault")
    assert url.startswith("otpauth://totp/vault:github?")
    assert "secret=JBSWY3DPEHPK3PXP" in url
