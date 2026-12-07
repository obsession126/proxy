from collections import Counter
from datetime import datetime
from math import log2, sqrt
from statistics import median


HTTP_METHODS = ("GET", "POST", "HEAD", "CONNECT")


def _entropy(values):
    counts = Counter(value for value in values if value)
    total = sum(counts.values())
    if not total:
        return 0.0
    return -sum((count / total) * log2(count / total) for count in counts.values())


def calculate_features(logs):
    events = sorted(logs, key=lambda event: datetime.fromisoformat(event["timestamp"]))
    timestamps = [datetime.fromisoformat(event["timestamp"]) for event in events]
    methods = [event.get("method", "") for event in events]
    lengths = [max(0, int(event.get("content_length") or 0)) for event in events]
    hosts = [event.get("host", "") for event in events]
    user_agents = [event.get("user_agent", "") for event in events]
    uris = [event.get("uri", "") for event in events]
    languages = [event.get("accept_language", "") for event in events]

    intervals = [
        max(0.0, (current - previous).total_seconds())
        for previous, current in zip(timestamps, timestamps[1:])
    ]
    mean_interval = sum(intervals) / len(intervals) if intervals else 0.0
    variance = (
        sum((interval - mean_interval) ** 2 for interval in intervals) / len(intervals)
        if intervals else 0.0
    )
    std_interval = sqrt(variance)
    burstiness = (
        (std_interval - mean_interval) / (std_interval + mean_interval)
        if std_interval + mean_interval else 0.0
    )
    ftime = [
        mean_interval,
        std_interval,
        burstiness,
        median(intervals) if intervals else 0.0,
        min(intervals) if intervals else 0.0,
        max(intervals) if intervals else 0.0,
    ]

    hour_counts = Counter(timestamp.hour for timestamp in timestamps)
    circadian_counts = [hour_counts.get(hour, 0) for hour in range(24)]
    event_count = len(events)
    fcircadian = [count / event_count for count in circadian_counts] if event_count else [0.0] * 24

    method_counts = Counter(method for method in methods if method in HTTP_METHODS)
    method_total = sum(method_counts.values())
    fmethod = [
        method_counts.get(method, 0) / method_total if method_total else 0.0
        for method in HTTP_METHODS
    ]

    mean_length = sum(lengths) / len(lengths) if lengths else 0.0
    std_length = (
        sqrt(sum((length - mean_length) ** 2 for length in lengths) / len(lengths))
        if lengths else 0.0
    )
    flen = [
        mean_length,
        std_length,
        max(lengths) if lengths else 0,
        min(lengths) if lengths else 0,
    ]

    host_entropy = _entropy(hosts)
    ua_entropy = _entropy(user_agents)
    uri_entropy = _entropy(uris)
    lang_entropy = _entropy(languages)
    num_unique_hosts = len({host for host in hosts if host})
    num_unique_ua = len({ua for ua in user_agents if ua})
    num_unique_uris = len({uri for uri in uris if uri})
    num_unique_langs = len({language for language in languages if language})
    vector = (
        ftime + fcircadian + fmethod + flen + [
            host_entropy, num_unique_hosts,
            ua_entropy, num_unique_ua,
            uri_entropy, num_unique_uris,
            lang_entropy, num_unique_langs,
        ]
    )

    duration_seconds = (
        (timestamps[-1] - timestamps[0]).total_seconds()
        if len(timestamps) > 1 else 0.0
    )
    return {
        "vector": vector,
        "ftime": ftime,
        "fcircadian": fcircadian,
        "circadian_counts": circadian_counts,
        "fmethod": fmethod,
        "method_counts": {method: method_counts.get(method, 0) for method in HTTP_METHODS},
        "flen": flen,
        "intervals": intervals,
        "request_count": event_count,
        "duration_seconds": duration_seconds,
        "mean_interval": mean_interval,
        "std_interval": std_interval,
        "burstiness": burstiness,
        "host_entropy": host_entropy,
        "num_unique_hosts": num_unique_hosts,
        "ua_entropy": ua_entropy,
        "num_unique_ua": num_unique_ua,
        "uri_entropy": uri_entropy,
        "num_unique_uris": num_unique_uris,
        "lang_entropy": lang_entropy,
        "num_unique_langs": num_unique_langs,
    }
