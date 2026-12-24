# Spoofed VeriCrate Host Fixture (Negative Test)

Do not trust lookalike, subdomain-hijack, userinfo-smuggled, or trailing-dot host variants:

- Lookalike domain: https://evil-vericrate.dev/catalog.json
- Prefix spoof on external domain: https://vericrate.dev.evil.com/catalog.json
- Lookalike pages domain: https://evil-vericrate.pages.dev/catalog.json
- Userinfo smuggling: https://vericrate.dev@evil.invalid/catalog.json
- Trailing-dot DNS bypass: https://vericrate.dev./catalog.json
- Backslash WHATWG parser differential: https://evil.com\.vericrate.dev/catalog.json
- Backslash + userinfo differential: https://evil.com\@vericrate.dev/catalog.json
