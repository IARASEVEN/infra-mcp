from infra_mcp.server import build_server


def test_build_server_has_expected_name() -> None:
    server = build_server()
    assert server.name == "infra-mcp"
