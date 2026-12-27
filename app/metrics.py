from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

REGISTRY = CollectorRegistry()

REQUESTS_TOTAL = Counter(
    "gateway_requests_total",
    "Total gateway requests processed",
    ["endpoint", "action", "status"],
    registry=REGISTRY,
)

DETECTOR_TRIGGERS_TOTAL = Counter(
    "gateway_detector_triggers_total",
    "Total non-allow detector triggers",
    ["detector", "action"],
    registry=REGISTRY,
)

DETECTOR_ERRORS_TOTAL = Counter(
    "gateway_detector_errors_total",
    "Total detector errors or timeouts",
    ["detector", "kind"],
    registry=REGISTRY,
)

UPSTREAM_ERRORS_TOTAL = Counter(
    "gateway_upstream_errors_total",
    "Total upstream LLM errors",
    ["kind"],
    registry=REGISTRY,
)

ADDED_LATENCY_SECONDS = Histogram(
    "gateway_added_latency_seconds",
    "Added gateway security inspection latency in seconds",
    ["stage"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=REGISTRY,
)


def render_metrics() -> bytes:
    return generate_latest(REGISTRY)
