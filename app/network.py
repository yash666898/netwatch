import os
import platform
import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import ip_address, ip_network


class NetworkToolError(RuntimeError):
    pass


def infer_device_type(ip_address, hostname=None, services=None):
    """Return a cautious, best-effort device label from visible network clues."""
    clues = f"{hostname or ''} {' '.join(services or [])}".lower()
    if any(word in clues for word in ("printer", "print", "ipp", "jetdirect")):
        return "Printer"
    if any(word in clues for word in ("iphone", "android", "oppo", "realme", "samsung", "redmi", "pixel", "mobile")):
        return "Mobile device"
    if any(word in clues for word in ("laptop", "desktop", "workstation", "macbook", "windows", "microsoft-ds", "netbios")):
        return "Computer"
    if any(word in clues for word in ("tv", "chromecast", "roku", "firetv", "bravia", "media")):
        return "Media device"
    if any(word in clues for word in ("router", "gateway", "openwrt", "mikrotik")) or ip_address.endswith(".1"):
        return "Router / gateway"
    return "Unknown"


def validate_target(target):
    try:
        return str(ip_network(target, strict=False))
    except ValueError as error:
        raise NetworkToolError("Enter a valid IP address or CIDR subnet, such as 192.168.1.0/24.") from error


def subnet_from_router(router_ip, prefix_length):
    """Derive the local network to scan from an authorised router address."""
    try:
        address = ip_address(router_ip)
        prefix_length = int(prefix_length)
        if address.version != 4 or not 8 <= prefix_length <= 30:
            raise ValueError
        return str(ip_network(f"{address}/{prefix_length}", strict=False))
    except ValueError as error:
        raise NetworkToolError("Enter a valid IPv4 router address and choose a network size between /8 and /30.") from error


def require_nmap():
    """Return Nmap's executable, including common Windows install locations.

    A desktop-launched Python process can retain an older PATH after Nmap is
    installed. Checking the official default folders keeps the app usable in
    that situation without requiring a system restart.
    """
    executable = shutil.which("nmap")
    if executable:
        return executable

    if platform.system().lower() == "windows":
        candidates = (
            r"C:\\Program Files\\Nmap\\nmap.exe",
            r"C:\\Program Files (x86)\\Nmap\\nmap.exe",
        )
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate

    raise NetworkToolError("Nmap was not found. Install it and ensure its folder is in PATH, then restart the app.")


def run_command(command, timeout=120):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        raise NetworkToolError("The network command timed out.") from error
    except OSError as error:
        raise NetworkToolError(f"Unable to start the network command: {error}") from error


def discover(target):
    target = validate_target(target)
    nmap = require_nmap()
    # -R asks Nmap to resolve hostnames where DNS or the local network permits it.
    result = run_command([nmap, "-sn", "-R", "-oG", "-", target])
    if result.returncode not in (0, 1):
        raise NetworkToolError(result.stderr.strip() or "Nmap discovery failed.")
    hosts = []
    for line in result.stdout.splitlines():
        if not line.startswith("Host:") or "Status: Up" not in line:
            continue
        match = re.match(r"Host:\s+(\S+)\s*(?:\(([^)]*)\))?", line)
        if not match:
            continue
        mac = re.search(r"MAC:\s+([0-9A-F:]+)", line, re.I)
        hostname = (match.group(2) or "").strip() or None
        if not hostname:
            try:
                hostname = socket.gethostbyaddr(match.group(1))[0]
            except (socket.herror, socket.gaierror, OSError):
                pass
        hosts.append({"ip_address": match.group(1), "hostname": hostname, "mac_address": mac.group(1) if mac else None})
    return hosts


def discover_live(target, on_host):
    """Discover hosts and call ``on_host`` as Nmap reports each live device."""
    target = validate_target(target)

    # On some Windows installations Nmap's host-discovery engine can block
    # indefinitely when its packet-capture driver is unavailable, even though
    # the router and hosts respond to ordinary ICMP. Use a short, parallel ping
    # sweep for local-size inventories so the dashboard continues to update.
    if platform.system().lower() == "windows":
        network = ip_network(target, strict=False)
        if network.num_addresses > 1024:
            raise NetworkToolError("Live discovery on Windows is limited to subnets of 1,024 addresses or fewer.")

        def probe(address):
            result = run_command(["ping", "-n", "1", "-w", "750", str(address)], timeout=3)
            return str(address) if result.returncode == 0 else None

        hosts = []
        with ThreadPoolExecutor(max_workers=32) as executor:
            futures = [executor.submit(probe, address) for address in network.hosts()]
            for future in as_completed(futures):
                address = future.result()
                if address is None:
                    continue
                host = {"ip_address": address, "hostname": None, "mac_address": None}
                hosts.append(host)
                on_host(host)
        return hosts

    nmap = require_nmap()
    try:
        process = subprocess.Popen(
            # -n prevents slow DNS lookups from holding up live discovery.
            # Hostnames are resolved separately by the background job.
            # Keep local inventory scans responsive. A host which silently drops
            # probes must not make the dashboard look stuck for several minutes.
            [nmap, "-sn", "-T4", "-n", "--max-retries", "1", "--initial-rtt-timeout", "500ms",
             "--max-rtt-timeout", "1000ms", "--host-timeout", "10s", "-oG", "-", target],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
    except OSError as error:
        raise NetworkToolError(f"Unable to start the network command: {error}") from error

    hosts = []
    try:
        for line in process.stdout:
            if not line.startswith("Host:") or "Status: Up" not in line:
                continue
            match = re.match(r"Host:\s+(\S+)\s*(?:\(([^)]*)\))?", line)
            if not match:
                continue
            mac = re.search(r"MAC:\s+([0-9A-F:]+)", line, re.I)
            hostname = (match.group(2) or "").strip() or None
            host = {"ip_address": match.group(1), "hostname": hostname, "mac_address": mac.group(1) if mac else None}
            hosts.append(host)
            on_host(host)
        stderr = process.stderr.read()
        return_code = process.wait()
        if return_code not in (0, 1):
            raise NetworkToolError(stderr.strip() or "Nmap discovery failed.")
    finally:
        if process.poll() is None:
            process.kill()
    return hosts


def ping(ip_address):
    flag = "-n" if platform.system().lower() == "windows" else "-c"
    result = run_command(["ping", flag, "3", ip_address], timeout=20)
    output = (result.stdout or "") + (result.stderr or "")
    latency = re.search(r"(?:Average =|avg =).*?(\d+(?:\.\d+)?)\s*ms", output, re.I)
    if not latency:
        latency = re.search(r"time[=<](\d+(?:\.\d+)?)\s*ms", output, re.I)
    loss = re.search(r"(?:\((\d+)%\s*loss\)|([0-9.]+)%\s*packet loss)", output, re.I)
    loss_pct = float(next((part for part in loss.groups() if part is not None), 100)) if loss else (0 if result.returncode == 0 else 100)
    return {"reachable": result.returncode == 0, "latency_ms": float(latency.group(1)) if latency else None, "packet_loss_pct": loss_pct}


def port_scan(ip_address):
    nmap = require_nmap()
    result = run_command([nmap, "-sT", "-sV", "--top-ports", "100", "-oG", "-", ip_address])
    if result.returncode not in (0, 1):
        raise NetworkToolError(result.stderr.strip() or "Nmap port scan failed.")
    ports = []
    for line in result.stdout.splitlines():
        if "Ports:" not in line:
            continue
        for item in line.split("Ports:", 1)[1].split(","):
            fields = item.strip().split("/")
            if len(fields) >= 5 and fields[1] == "open":
                ports.append({"port": int(fields[0]), "state": fields[1], "protocol": fields[2], "service": fields[4] or "unknown"})
    return ports
