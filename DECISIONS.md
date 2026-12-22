# Decisions
- 2026-12-22: Password Exposure, v0.1.0 prototype; provisional name. Reuse existing repo and preserve historical Python Worker without deploying it.
- Web Crypto SHA-1 is required by HIBP's range protocol; it is not suitable for password storage. Match exact suffix locally, ignore zero-count padding, bound response and input size, fail closed. No auto-check, raw secret, full hash, proxy, history, analytics or exports.
- Theme preference is the only persistent browser state. Static assets and explicit HTTPS HIBP endpoint only. Public demo uses fictional fixture. A trustworthy endpoint, device, hosting code and browser remain assumptions; prefix exposure is not anonymity.
- Ship via static public/ output only; no dependency build. Stage on feature branch; do not merge before review and release gate.
