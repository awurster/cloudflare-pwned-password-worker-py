# QA · 2026-12-22
- PASS: Node v24, 12/12 unit tests. Standard SHA-1 vector, UTF-8/whitespace, input bound, exact match, padding, no match, malformed and oversized response, single padded prefix-only GET with no credentials/referrer/body, malformed hash rejection, HTTP error, stream bound, fictional demo.
- Source review: no analytics, credential persistence, dynamic HTML rendering, external script fonts or libraries, and no user credentials or employer data in new files. Only theme localStorage. Static CSP restricts network to HIBP; Cloudflare headers add frame protection.
- Browser QA script prepared; local attempt blocked by missing Chromium binary. Mobile layout, keyboard/focus, theme, actual network and browser storage inspection, live HIBP response, deployed headers and staging remain unverified. Separate ChatGPT and Claude smoke tests not performed; no claim of compatibility beyond documented portable source.
- No JSON/CSV/PDF exports intentionally; no user data retention. Existing legacy dependencies and history not audited and excluded from static deployment.
- No production release. Owner review and staging verification required.
