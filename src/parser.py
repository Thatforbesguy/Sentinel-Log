import re
import ipaddress

# Strict IPv4 regex: matches 0.0.0.0 to 255.255.255.255
# Octet: 25[0-5] | 2[0-4][0-9] | 1[0-9]{2} | [1-9]?[0-9]
OCTET_REGEX = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
IPV4_REGEX = re.compile(rf"(?<![\d.])(?:{OCTET_REGEX}\.){{3}}{OCTET_REGEX}(?![\d.])")

def extract_ips(text: str) -> list[str]:
    """Extracts all valid IPv4 addresses from a given string."""
    return IPV4_REGEX.findall(text)

def is_public_ip(ip_str: str) -> bool:
    """
    Checks if an IP address is a public, routable IP.
    Filters out RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
    loopback, multicast, and other reserved blocks.
    """
    try:
        ip = ipaddress.IPv4Address(ip_str)
        # is_global checks if the IP is globally routable
        # is_private specifically checks RFC1918, RFC4193, etc.
        return ip.is_global and not ip.is_private
    except ipaddress.AddressValueError:
        return False
