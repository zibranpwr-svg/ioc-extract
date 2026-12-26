from ioc_extract import defang, extract, refang

SAMPLE = """
Visit hxxps://evil[.]example[.]com/login?x=1 now. Contact bad@phish.example.org.
C2 at 203.0.113.7 and 198.51.100[.]23. Invalid: 999.1.1.1. File: report.pdf
md5 d41d8cd98f00b204e9800998ecf8427e
sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709
sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
"""


def test_refang():
    assert refang("hxxp://a[.]b") == "http://a.b"
    assert refang("user[at]a(dot)com") == "user@a.com"


def test_defang():
    assert defang("http://a.com/x") == "hxxp://a[.]com/x"
    assert defang("a@b.com") == "a[@]b[.]com"


def test_extract():
    r = extract(SAMPLE)
    assert r["urls"] == ["https://evil.example.com/login?x=1"]
    assert r["emails"] == ["bad@phish.example.org"]
    assert r["ipv4"] == ["198.51.100.23", "203.0.113.7"]
    assert "evil.example.com" in r["domains"]
    assert "phish.example.org" in r["domains"]
    assert "report.pdf" not in r["domains"]
    assert "999.1.1.1" not in r["ipv4"]
    assert r["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert r["sha1"] == ["da39a3ee5e6b4b0d3255bfef95601890afd80709"]
    assert len(r["sha256"]) == 1
