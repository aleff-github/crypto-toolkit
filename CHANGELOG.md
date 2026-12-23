# Changelog

## 1.1.0 - 2026-12-23

### Added

- The extension works in untrusted workspaces (Restricted Mode).

### Changed

- With the `replace` output mode, Decode JWT opens the side panel instead of overwriting the token. Other output modes are unchanged.

### Fixed

- Cancelling a prompt no longer shows an error message.
- The `smartDecode.showLowConfidence` and `smartDecode.includeReasons` settings now take effect.

## 1.0.2 - 2026-12-23

### Fixed

- JSON Pretty/Minify and Smart Detect keep large integers, decimals and duplicate keys exactly as written.
- Base64, Base64URL, Hex and AES decoding show binary data as hex in the side panel instead of replacing the selection with corrupted text.
- AES-GCM Decrypt rejects truncated authentication tags.
- AES Decrypt reads `iv`, `nonce` and `tag` as hex when the payload declares `"encoding": "hex"`.
- Pressing Esc on an AES encoding prompt cancels the operation.
- Decode JWT accepts unsecured `alg=none` tokens with an empty signature, and out-of-range dates no longer fail.
- Smart Detect no longer slows down sharply on long selections; selections over 1,000,000 characters are rejected.
- Smart Detect recognizes UUID versions 6 to 8 and `0x`-prefixed hex. Hex Decode also accepts the `0x` prefix.
- HTML Decode supports common named entities and leaves invalid code points unchanged.
- Unix Timestamp Decode accepts only 10 or 13 digits.
- Corrected typos, including the install command in the README.

### Added

- `LICENSE` file (GPL-3.0).
- Continuous integration checks on pushes to `main` and on pull requests.

## 1.0.0 - 2026-05-07

Initial Marketplace-ready release.

### Added

- Native `Crypto` editor context menu.
- Encode/decode actions: Base64, Base64URL, Hex, URL, HTML.
- Hash actions: MD5, SHA1, SHA256, SHA512.
- HMAC actions: HMAC-SHA256, HMAC-SHA384, HMAC-SHA512.
- JWT Decode.
- AES-CBC and AES-GCM helpers.
- JSON, Unix timestamp, UUID, random token, sort lines and unique lines utilities.
- Smart Detect side panel.
- Offline/local-only design with no telemetry or network calls.

### Removed before public release

- Experimental Workbench/WebView panel.
- Experimental advanced JWT signing/verification menu items.
- Experimental Recipes and Web Security menus.
