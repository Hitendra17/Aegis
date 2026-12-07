import pytest
from aegis.authorization import validate_local_lab_url


@pytest.mark.parametrize("url", ["http://localhost:8001", "http://127.0.0.1", "http://lab:8001"])
def test_allowed_local_targets(url):
    assert validate_local_lab_url(url) == url


@pytest.mark.parametrize("url", ["https://localhost", "http://example.com", "http://169.254.169.254", "http://localhost:22", "http://user@localhost"])
def test_rejects_non_lab_targets(url):
    with pytest.raises(ValueError):
        validate_local_lab_url(url)
