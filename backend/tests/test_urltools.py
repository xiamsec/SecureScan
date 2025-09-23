# tests/test_urltools.py
import pytest
from utils.urltools import normalize_url, same_origin

def test_normalize_and_same_origin():
    base = "https://example.com/base/"
    assert normalize_url(base, "/test") == "https://example.com/test"
    assert normalize_url(base, "http://other.com/x") == "http://other.com/x"
    assert same_origin("https://example.com", "https://example.com/path")
    assert not same_origin("https://example.com", "http://example.com")
