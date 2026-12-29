# Changelog

## [1.3.3] — 2026-12-23

### Fixes
- Fixed an HTTP/2 client issue where, after the server sent GOAWAY, some in-flight requests the server would not process were left waiting until the connection closed. These requests now fail right away with `AWS_ERROR_HTTP_GOAWAY_RECEIVED`, so they can be retried on a new connection.
- Fixed an HTTP/2 client crash when `aws_http_stream_update_window()` or `aws_http2_stream_write_data()` is called on a stream after `aws_http_stream_cancel()` or `aws_http2_stream_reset()`, before the cancel has been processed. Writes queued before the reset now complete with `AWS_ERROR_HTTP_STREAM_HAS_COMPLETED`.

## [1.3.2] — 2026-12-11

### Fixes
- Resume an HTTP/2 stream stalled on the peer's flow-control window (256 bytes or less) when the peer's SETTINGS_INITIAL_WINDOW_SIZE raises it; previously the stream never sent again and the request hung with no error.

## [1.0.0]

Official release of 1.0.0.
