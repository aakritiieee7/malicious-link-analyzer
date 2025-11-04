import socket
import ipaddress
from typing import List


def resolve_ips(hostname: str) -> List[str]:
    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast
    except Exception:
        return True


def is_private_host(hostname: str) -> bool:
    for ip in resolve_ips(hostname):
        if is_private_ip(ip):
            return True
    return False
