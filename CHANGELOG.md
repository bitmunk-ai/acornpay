# Changelog

All notable changes to AcornPay are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-26

### Changed
- Upgraded AcornPay to **Bitmunk `0.4.1`** and updated bundled Acorn dependencies (`bm_web_kit` `0.4.2`, `bm_odm` `0.2.0`, `bm_json` `0.1.1`, `bm_base64` `0.1.1`).
- Migrated HTTP and Typed RPC handlers, router, and inline tests to typed `HttpRequest` / `HttpResponse` (removing string HTTP status lines and ambient `http.req_header` / test header globals).
- Adopted Bitmunk's 12-capability model across modules and `acorn.bm` / `acorn.lock.json` (`cache`, `clock`, and `rand` ceilings; canonical `allow_uses` lockfile key).
- Migrated option-returning `Str.byte_at`, `Bytes.byte_at`, and `Str.find_byte` calls (`.unwrap_or(-1)`) and replaced removed `StrBuf.push_str` calls with `StrBuf.push`.

## [0.1.0] - 2026-12-26

### Added
- Initial release of AcornPay: formally `@verified` Bitmunk consumer mini-bank, AI refund dispute concierge (Chippy via `decide<T>` + `answer<T>`), `bm_odm` Firestore ledger, `Secret<Str>` \$5,000 USDC vault challenge, and 8-vector red-team suite.
