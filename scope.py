import ipaddress
import os
import re
import subprocess


IS_WINDOWS = os.name == "nt"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _command(args, timeout=5):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False,
                           creationflags=_NO_WINDOW)
        return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _windows_default():
    ps = ("Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway -and $_.IPv4Address} | "
          "Select-Object -First 1 | ForEach-Object { $_.InterfaceAlias + '|' + $_.IPv4Address.IPAddress + '|' + "
          "$_.IPv4Address.PrefixLength + '|' + $_.IPv4DefaultGateway.NextHop }")
    out = _command(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=15)
    parts = out.strip().splitlines()[0].split("|") if out.strip() else []
    if len(parts) == 4:
        return parts[0], f"{parts[1]}/{parts[2]}", parts[3]
    return None, None, None


def default_gateway():
    if IS_WINDOWS:
        return _windows_default()[2]
    m = re.search(r"default via ([\d.]+)", _command(["ip", "-4", "route", "show", "default"]))
    return m.group(1) if m else None


def default_interface():
    if IS_WINDOWS:
        return _windows_default()[0]
    out = _command(["ip", "-4", "route", "show", "default"])
    m = re.search(r"\bdev\s+([^\s]+)", out)
    return m.group(1) if m else None


def local_network():
    iface = default_interface()
    if not iface:
        return None, None
    if IS_WINDOWS:
        out = f"inet {_windows_default()[1]}"
    else:
        out = _command(["ip", "-o", "-4", "addr", "show", "dev", iface])
    for line in out.splitlines():
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
        if not m:
            continue
        try:
            interface = ipaddress.ip_interface(m.group(1))
            network = interface.network
            if interface.ip.is_private and not interface.ip.is_loopback:

                if network.num_addresses > 1024:
                    network = ipaddress.ip_network(f"{interface.ip}/24", strict=False)
                return iface, network
        except ValueError:
            continue
    return iface, None


def allowed_networks():
    raw = os.environ.get("BANET_EXTRA_CIDRS", "").strip()
    networks = []
    for item in filter(None, (x.strip() for x in raw.split(","))):
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid BANET_EXTRA_CIDRS entry: {item}") from exc
        if not (net.is_private or net.is_loopback):
            raise ValueError(f"Only private/loopback CIDRs are permitted: {item}")
        networks.append(net)
    return networks


def target_allowed(target, primary=None):
    try:
        addr = ipaddress.ip_address(str(target))
    except ValueError:
        return False
    if not (addr.is_private or addr.is_loopback or addr.is_link_local):
        return False
    networks = []
    if primary:
        networks.append(ipaddress.ip_network(primary, strict=False)
                        if isinstance(primary, str) else primary)
    networks.extend(allowed_networks())
    return any(addr in net for net in networks)


def assert_target_allowed(target, primary=None):
    if not target_allowed(target, primary):
        raise ValueError(f"Target {target} is outside BANET's authorized scan scope.")
