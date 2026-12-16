import pytest
from agentshield.mcp.network import UnsafeEndpoint, validate_server_endpoint


def test_requires_https():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("http://example.com/mcp")


def test_blocks_localhost():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("https://localhost/mcp")


def test_blocks_metadata_host():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("https://metadata.google.internal/computeMetadata/v1")


def test_blocks_private_ip():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("https://10.0.0.5/mcp")


def test_private_override_does_not_allow_loopback_or_metadata():
    for endpoint in ("https://127.0.0.1/mcp", "https://169.254.169.254/latest/meta-data",
                     "https://[::1]/mcp", "https://[fe80::1]/mcp"):
        with pytest.raises(UnsafeEndpoint):
            validate_server_endpoint(endpoint, allow_private=True)


def test_private_override_allows_private_service_address():
    assert validate_server_endpoint("https://10.0.0.5/mcp", allow_private=True)


def test_rejects_url_credentials():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("https://user:pass@example.com/mcp")


def test_rejects_malformed_port():
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint("https://example.com:99999/mcp")

@pytest.mark.parametrize("host", ["0.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "100.64.0.1"])
def test_private_override_does_not_allow_reserved_addresses(host):
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint(f"https://{host}/mcp", allow_private=True)

@pytest.mark.parametrize("url", ["https://@10.0.0.5/mcp", "https://10.0.0.5/\nmcp", "https://10.0.0.5/\\mcp"])
def test_ambiguous_endpoint_syntax_rejected(url):
    with pytest.raises(UnsafeEndpoint):
        validate_server_endpoint(url, allow_private=True)
