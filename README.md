# Password Exposure · v0.1.1 prototype

A standalone, privacy-oriented browser interface for checking fictional or retired passwords against the Have I Been Pwned (HIBP) Pwned Passwords corpus. Originally a 2020 Python/Cloudflare Worker experiment; the new static implementation hashes in the browser rather than accepting passwords via a server.

## Start in 60 seconds
Clone or download this branch, then run:
    
    python3 -m http.server 8000 --bind 127.0.0.1 --directory public

Open http://127.0.0.1:8000. Try **Try offline demo** for a fictional result without an external request. Only use made-up or retired passwords in the live checker; never enter active credentials. HTTPS or localhost and a modern browser with Web Crypto are required. No package installation is needed for the app. A live check needs internet access to HIBP; the demo does not.

## Data flow and limits
- A deliberate check hashes exact UTF-8 input locally using SHA-1 for compatibility with the HIBP lookup only. The input field clears immediately. No password, full hash, suffix or result is transmitted by the app.
- A GET to https://api.pwnedpasswords.com/range/ sends just five uppercase hex characters with Add-Padding: true. No cookies, referrer, request body, automatic query, proxy, analytics or persistent result storage. The service still sees IP, timing and partial hash; extension, browser, host and device trust remain necessary.
- Exact suffix and positive prevalence count are matched locally; padding zeroes ignored. Errors, invalid/oversized responses and timeouts yield no conclusion. A no-match outcome is NOT proof of safety.
- Only theme choice is saved locally. No export or history is provided to avoid credential retention. JavaScript memory erasure is not guaranteed.
- Official follow-up links open HIBP's password and email search pages separately without prefilled values, hashes, or results. Password lookups return prevalence only, not breach names or identities. Email breach search is a separate HIBP service.
- Source/format details: [HIBP API](https://haveibeenpwned.com/API/v3#PwnedPasswords).

## Agents and tests
Read AGENTS.md and DECISIONS.md. Run `node --test tests.mjs` (Node 20+ recommended). The offline fixture is deterministic: the hash of a fictional phrase is matched with a made-up count of 42. The optional browser-qa.cjs requires an installed Playwright and working Chromium; use only mocked lookups. The app requires no Node dependencies.

## Deployment
Static Cloudflare Pages: branch preview, framework preset None, no build command, root directory public, output directory `.` (or repository root and output directory `public`). The standalone staging project points to the feature branch. Deploy only this folder, never the legacy Python handler or project root. Preview URL must be verified before release; owner approval required for production. Existing worker and webpack assets are historical and not part of this deployment. Rollback by reverting the release commit or choosing a previous verified Pages deployment.

## Historical attribution (original README)
The Python Worker was an exercise in experimenting with Python ports for Cloudflare Workers and HIBP APIs, with an unresolved Transcrypt/requests import issue. Historical sources:
- https://blog.cloudflare.com/using-cloudflare-workers-to-identify-pwned-passwords/
- https://gist.github.com/jgrahamc/21f31c8fb4b2c27bda4f605197d5143f
- https://gitlab.com/kitsunix/pyHIBP/

Original code and license notices preserved. The new implementation has no third-party runtime dependencies. Secure UX draft v0.1 design baseline (theme tokens and controls).
