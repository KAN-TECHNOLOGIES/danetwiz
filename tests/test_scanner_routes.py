from unittest.mock import patch
import scanner


@patch("scope.IS_WINDOWS", False)
@patch("scope._command")
def test_gateway_and_interface_regexes_parse_linux_route(mock_cmd):
    mock_cmd.return_value = "default via 192.168.1.1 dev wlan0 proto dhcp"
    assert scanner.get_gateway_ip() == "192.168.1.1"
    assert scanner.get_default_iface() == "wlan0"


@patch("scope.IS_WINDOWS", True)
@patch("scope._command")
def test_windows_default_route_is_parsed(mock_cmd):
    mock_cmd.return_value = "Wi-Fi|192.168.1.20|24|192.168.1.1"
    import scope
    assert scope.default_gateway() == "192.168.1.1"
    assert str(scope.local_network()[1]) == "192.168.1.0/24"
