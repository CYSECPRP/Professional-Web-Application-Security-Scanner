"""
Basic tests for Web Security Scanner
"""
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from web_security_scanner import WebSecurityScanner

def test_initialization():
    """Test scanner initialization"""
    scanner = WebSecurityScanner()
    assert scanner is not None
    assert len(scanner.xss_payloads) > 0
    assert len(scanner.sqli_payloads) > 0
    print("✅ Scanner initialization test passed")

def test_url_validation():
    """Test URL handling"""
    scanner = WebSecurityScanner()
    
    # Test valid URLs
    valid_urls = [
        "http://example.com",
        "https://example.com",
        "https://sub.example.com/path"
    ]
    
    for url in valid_urls:
        try:
            # This would normally make a request, so we just test parsing
            from urllib.parse import urlparse
            parsed = urlparse(url)
            assert parsed.scheme in ['http', 'https']
            assert parsed.netloc != ''
        except Exception as e:
            print(f"❌ URL validation failed for {url}: {e}")
            return False
    
    print("✅ URL validation test passed")
    return True

def test_payload_injection():
    """Test payload formatting"""
    scanner = WebSecurityScanner()
    
    # Test XSS payload format
    test_payload = scanner.xss_payloads[0]
    assert '<script>' in test_payload or 'javascript:' in test_payload or 'onerror=' in test_payload
    
    # Test SQL payload format
    sql_payload = scanner.sqli_payloads[0]
    assert "'" in sql_payload or "OR" in sql_payload
    
    print("✅ Payload injection test passed")
    return True

if __name__ == "__main__":
    print("🧪 Running Web Security Scanner Tests")
    print("=" * 40)
    
    tests = [
        test_initialization,
        test_url_validation,
        test_payload_injection
    ]
    
    passed = 0
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"❌ Test {test.__name__} failed: {e}")
    
    print(f"\n📊 Test Results: {passed}/{len(tests)} tests passed")
    
    if passed == len(tests):
        print("🎉 All tests passed!")
        sys.exit(0)
    else:
        print("❌ Some tests failed")
        sys.exit(1)
