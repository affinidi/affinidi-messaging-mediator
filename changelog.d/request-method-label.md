### Changed — Requests are counted under known methods only

- The `method` label of `http_requests_total` and
  `http_request_duration_seconds` is one of the methods the HTTP specifications
  define, or `other`.
- Request timings are folded together every 5 seconds, no longer only when
  `/metrics` is read. `/readyz` lists the task as `metrics_upkeep`.
