import pytest


def pytest_make_parametrize_id(val):
    """Keep whole files out of the names of tests: some were 9 MB long."""
    return f"{len(val)}-bytes" if isinstance(val, bytes) and len(val) > 40 else None


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path_factory, monkeypatch):
    """Keep tests away from the user's real ~/.cache/zscan and API keys."""
    monkeypatch.setenv("ZSCAN_HOME", str(tmp_path_factory.mktemp("zscan-home")))
    for k in ("VT_API_KEY", "MALWAREBAZAAR_API_KEY", "ABUSE_CH_AUTH_KEY"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture(params=["plain", "fast"])
def backend(request, monkeypatch):
    """A decryption test twice: in plain Python, and with the cryptography package doing the work
    (when it is installed)."""
    from zscan import ciphers
    if request.param == "plain":
        monkeypatch.setattr(ciphers, "_backend", ())
    else:
        pytest.importorskip("cryptography")
        monkeypatch.setattr(ciphers, "_backend", None)          # loaded again on first use
    return request.param
