import sys
import os
# pyrefly: ignore [missing-import]
import pytest

# Add src to python path for testing
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

# pyrefly: ignore [missing-import]
from parser import extract_ips, is_public_ip

def test_extract_ips():
    # Valid IPs
    assert extract_ips("192.168.1.1") == ["192.168.1.1"]
    assert extract_ips("0.0.0.0 and 255.255.255.255") == ["0.0.0.0", "255.255.255.255"]
    assert extract_ips("Multiple IPs: 8.8.8.8, 1.1.1.1") == ["8.8.8.8", "1.1.1.1"]
    
    # Invalid IPs (out of range or malformed)
    assert extract_ips("999.999.999.999") == []
    assert extract_ips("256.256.256.256") == []
    assert extract_ips("1.2.3") == []
    assert extract_ips("1.2.3.4.5") == []

def test_is_public_ip():
    # Public
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("1.1.1.1") is True
    
    # Private / internal
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("172.16.0.1") is False
    assert is_public_ip("192.168.1.100") is False
    assert is_public_ip("127.0.0.1") is False  # Loopback
    assert is_public_ip("0.0.0.0") is False # Unspecified

def test_parse_sample_log():
    log_path = os.path.join(os.path.dirname(__file__), 'sample.log')
    with open(log_path, 'r') as f:
        content = f.read()
        
    extracted = extract_ips(content)
    # The valid IPs in the log (both public and private)
    expected_extracted = [
        "1.1.1.1", "8.8.8.8", "142.250.190.46", "8.8.8.8", # public
        "10.0.0.5", "172.16.5.4", "192.168.1.100", "127.0.0.1" # private
    ]
    assert set(extracted) == set(expected_extracted)
    assert len(extracted) == len(expected_extracted)
    
    # Filter public
    public_ips = [ip for ip in extracted if is_public_ip(ip)]
    expected_public = ["1.1.1.1", "8.8.8.8", "142.250.190.46", "8.8.8.8"]
    assert set(public_ips) == set(expected_public)
    assert len(public_ips) == len(expected_public)
