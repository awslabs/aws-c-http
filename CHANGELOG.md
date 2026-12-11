# Changelog

## [1.3.2] — 2026-12-11

### Fixes
- Resume an HTTP/2 stream stalled on the peer's flow-control window (256 bytes or less) when the peer's SETTINGS_INITIAL_WINDOW_SIZE raises it; previously the stream never sent again and the request hung with no error.

## [1.0.0]

Official release of 1.0.0.
