"""Prometheus metrics. Labels only use bounded values: no client names, addresses or raw paths."""

from prometheus_client import Counter, Gauge, Histogram

REQUESTS = Histogram(
    "gateway_http_request_duration_seconds",
    "Time to the end of the response, by route template.",
    ["method", "route", "status"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 120),
)
IN_FLIGHT = Gauge("gateway_http_requests_in_flight", "Requests being processed.")
SIGN_INS = Counter("gateway_sign_ins_total", "Client and operator sign-ins.", ["app", "method", "result"])
RATE_LIMITED = Counter("gateway_rate_limited_total", "Requests refused by a rate limit.", ["limit"])
UPSTREAM = Histogram("gateway_upstream_request_duration_seconds", "Artifactory request time.", ["kind", "result"])
STALE_METADATA = Counter("gateway_stale_metadata_total", "Metadata served past its lifetime.", ["app"])
SIGNATURE_FAILURES = Counter("gateway_signature_failures_total", "Release metadata that failed checks.", ["app"])
UPDATE_CHECKS = Counter("gateway_update_checks_total", "Update checks.", ["app", "channel", "result"])
ARTIFACT_REQUESTS = Counter("gateway_artifact_requests_total", "Artifact downloads.", ["app", "source"])
ARTIFACT_FILL_ERRORS = Counter("gateway_artifact_fill_errors_total", "Failed artifact transfers.", ["reason"])
ARTIFACT_CACHE_BYTES = Gauge("gateway_artifact_cache_bytes", "Size of the local artifact cache.")
MAIL = Counter("gateway_mail_total", "Messages handed to the mail server.", ["template", "result"])
CACHE_ERRORS = Counter("gateway_cache_errors_total", "Failed Redis operations.", ["operation"])
