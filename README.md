<div align="center">
    <h1>SerialAuth Server</h1>
    <p>The backend for SerialAuth.</p>
    <img src="https://img.shields.io/badge/C%2B%2B-20-2C5CE6?style=flat-square&labelColor=1B2230" alt="C++20">
    <img src="https://img.shields.io/badge/platform-Linux-2C5CE6?style=flat-square&labelColor=1B2230" alt="Linux">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Source--available-5B6779?style=flat-square&labelColor=1B2230" alt="License: Source-available"></a>
</div>

## About

SerialAuth is a license key and authentication service that developers use to protect and sell their software. It provides license keys, device binding and sessions.

This repository contains the server, written in C++20 for Linux. It uses PostgreSQL.

> [!NOTE]
> This project is in early development and isn't ready for use yet.

## Signed responses

Every answer to `/v1/check` is signed with ECDSA P-256 and SHA-256. The `Signature` header contains r and s as 128 hex digits. The signed text consists of the path, the request body and the response body, exactly as they were sent, joined with a line feed (`\n`) and without a trailing line feed.

```
/v1/check
{"app": "...", "key": "...", "hwid": "...", "nonce": "..."}
{"status": "valid", "expires": "2027-01-15T08:00:00Z", "time": "2026-12-25T10:12:31Z", "alg": "ES256", "kid": "0460fed4ba255a9d"}
```

Send a new random nonce with every request and verify the signature before reading anything from the answer. The `time` field is the server clock in UTC, so allow a small difference when comparing it.

The `kid` field identifies the key used to sign the answer. It is the first 16 hex digits of the uncompressed public key. A client should know two public keys so the server can change its key without breaking older versions.

## License

The code is source-available. You're free to read and check it, but you may not change, reuse or redistribute it. See [LICENSE](LICENSE).