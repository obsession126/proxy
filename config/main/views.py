import logging
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import redis
from django.http import HttpResponseNotAllowed, JsonResponse
from django.shortcuts import render, get_object_or_404
from django.views.decorators.csrf import ensure_csrf_cookie
from redis.exceptions import RedisError

from .models import UserSession
from .feature_engine import calculate_features
from .anomaly_detector import (
    MIN_BASELINE_WINDOWS,
    score_isolation_forest,
    train_isolation_forest,
)


logger = logging.getLogger(__name__)
REDIS_URL = os.environ.get("REDIS_URL", "redis://127.0.0.1:6379")
TELEMETRY_STREAM = "proxy:telemetry:v1"
MAX_PROFILE_EVENTS = 5000
PROFILE_STABILIZATION_REQUESTS = 30
BASELINE_WINDOW_SIZE = PROFILE_STABILIZATION_REQUESTS
BASELINE_SAMPLE_STRIDE = 5
MAX_BASELINE_SAMPLES = 500
ANOMALY_BASELINE_STATE_KEY = "proxy:anomaly:baseline:v1:state"
ANOMALY_BASELINE_SAMPLES_KEY = "proxy:anomaly:baseline:v1:samples"
ANOMALY_BASELINE_EVENTS_KEY = "proxy:anomaly:baseline:v1:events"
ANOMALY_BASELINE_CURSOR_KEY = "proxy:anomaly:baseline:v1:cursor"
ANOMALY_BASELINE_SEEN_KEY = "proxy:anomaly:baseline:v1:seen"
redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=1,
    socket_timeout=2,
)
redis_connection_available = None
_isolation_forest = None
_isolation_forest_version = None


def _baseline_state():
    state = redis_client.hgetall(ANOMALY_BASELINE_STATE_KEY)
    sample_count = redis_client.llen(ANOMALY_BASELINE_SAMPLES_KEY)
    return state, sample_count


def _collect_baseline_windows():
    cursor = redis_client.get(ANOMALY_BASELINE_CURSOR_KEY) or "0-0"
    rows = redis_client.xrange(
        TELEMETRY_STREAM,
        min=f"({cursor}",
        max="+",
        count=MAX_PROFILE_EVENTS,
    )
    for event_id, fields in rows:
        try:
            timestamp = datetime.fromisoformat(fields["timestamp"])
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            event = {
                "timestamp": timestamp.isoformat(),
                "method": fields["method"],
                "uri": fields.get("uri", ""),
                "host": fields.get("host", ""),
                "content_length": (
                    max(0, int(fields["content_length"]))
                    if fields.get("content_length") else None
                ),
                "user_agent": fields.get("user_agent", ""),
                "accept_language": fields.get("accept_language", ""),
            }
        except (KeyError, TypeError, ValueError):
            redis_client.set(ANOMALY_BASELINE_CURSOR_KEY, event_id)
            continue

        redis_client.rpush(ANOMALY_BASELINE_EVENTS_KEY, json.dumps(event))
        redis_client.ltrim(
            ANOMALY_BASELINE_EVENTS_KEY,
            -BASELINE_WINDOW_SIZE,
            -1,
        )
        seen = redis_client.incr(ANOMALY_BASELINE_SEEN_KEY)
        if (
            seen >= BASELINE_WINDOW_SIZE
            and (seen - BASELINE_WINDOW_SIZE) % BASELINE_SAMPLE_STRIDE == 0
        ):
            window_rows = [
                json.loads(raw)
                for raw in redis_client.lrange(
                    ANOMALY_BASELINE_EVENTS_KEY,
                    0,
                    -1,
                )
            ]
            vector = calculate_features(window_rows)["vector"]
            redis_client.rpush(ANOMALY_BASELINE_SAMPLES_KEY, json.dumps(vector))
            redis_client.ltrim(
                ANOMALY_BASELINE_SAMPLES_KEY,
                -MAX_BASELINE_SAMPLES,
                -1,
            )
        redis_client.set(ANOMALY_BASELINE_CURSOR_KEY, event_id)


def _load_isolation_forest(state, sample_count):
    global _isolation_forest, _isolation_forest_version

    version = state.get("version")
    if state.get("status") != "trained" or not version:
        return None
    if _isolation_forest is not None and _isolation_forest_version == version:
        return _isolation_forest

    raw_samples = redis_client.lrange(ANOMALY_BASELINE_SAMPLES_KEY, 0, -1)
    if len(raw_samples) != sample_count:
        raise ValueError("Baseline sample count changed while loading the model")
    samples = [json.loads(sample) for sample in raw_samples]
    _isolation_forest = train_isolation_forest(samples)
    _isolation_forest_version = version
    return _isolation_forest


def anomaly_baseline(request):
    global _isolation_forest, _isolation_forest_version

    if request.method == "GET":
        try:
            state, sample_count = _baseline_state()
        except RedisError:
            return JsonResponse(
                {"error": "Telemetry store unavailable"},
                status=503,
            )
        return JsonResponse({
            "status": state.get("status", "empty"),
            "sample_count": sample_count,
            "minimum_samples": MIN_BASELINE_WINDOWS,
            "window_size": BASELINE_WINDOW_SIZE,
        })

    if request.method != "POST":
        return HttpResponseNotAllowed(["GET", "POST"])

    try:
        payload = json.loads(request.body or b"{}")
    except (TypeError, ValueError):
        return JsonResponse({"error": "Invalid JSON request"}, status=400)
    if not isinstance(payload, dict):
        return JsonResponse({"error": "Request body must be a JSON object"}, status=400)
    action = payload.get("action")

    try:
        if action == "start":
            latest = redis_client.xrevrange(TELEMETRY_STREAM, count=1)
            cursor = latest[0][0] if latest else "0-0"
            pipeline = redis_client.pipeline()
            pipeline.delete(
                ANOMALY_BASELINE_SAMPLES_KEY,
                ANOMALY_BASELINE_EVENTS_KEY,
                ANOMALY_BASELINE_SEEN_KEY,
            )
            pipeline.set(ANOMALY_BASELINE_CURSOR_KEY, cursor)
            pipeline.hset(
                ANOMALY_BASELINE_STATE_KEY,
                mapping={"status": "capturing", "version": ""},
            )
            pipeline.execute()
            _isolation_forest = None
            _isolation_forest_version = None
            return JsonResponse({
                "status": "capturing",
                "sample_count": 0,
                "minimum_samples": MIN_BASELINE_WINDOWS,
                "window_size": BASELINE_WINDOW_SIZE,
            })

        if action == "stop":
            state, _ = _baseline_state()
            if state.get("status") == "capturing":
                _collect_baseline_windows()
            state, sample_count = _baseline_state()
            if state.get("status") != "capturing":
                return JsonResponse(
                    {"error": "Baseline collection is not active"},
                    status=409,
                )
            if sample_count < MIN_BASELINE_WINDOWS:
                return JsonResponse({
                    "error": (
                        f"Need {MIN_BASELINE_WINDOWS} baseline windows; "
                        f"collected {sample_count}"
                    ),
                    "status": "capturing",
                    "sample_count": sample_count,
                    "minimum_samples": MIN_BASELINE_WINDOWS,
                }, status=409)

            samples = [
                json.loads(sample)
                for sample in redis_client.lrange(
                    ANOMALY_BASELINE_SAMPLES_KEY,
                    0,
                    -1,
                )
            ]
            model = train_isolation_forest(samples)
            version = uuid.uuid4().hex
            pipeline = redis_client.pipeline()
            pipeline.hset(
                ANOMALY_BASELINE_STATE_KEY,
                mapping={"status": "trained", "version": version},
            )
            pipeline.delete(ANOMALY_BASELINE_EVENTS_KEY, ANOMALY_BASELINE_SEEN_KEY)
            pipeline.execute()
            _isolation_forest = model
            _isolation_forest_version = version
            return JsonResponse({
                "status": "trained",
                "sample_count": sample_count,
                "minimum_samples": MIN_BASELINE_WINDOWS,
                "window_size": BASELINE_WINDOW_SIZE,
            })
    except RedisError:
        logger.exception("Could not update Isolation Forest baseline")
        return JsonResponse(
            {"error": "Could not access telemetry baseline in Redis"},
            status=503,
        )
    except (TypeError, ValueError) as error:
        logger.exception("Could not train Isolation Forest baseline")
        return JsonResponse({"error": str(error)}, status=422)

    return JsonResponse({"error": "Action must be 'start' or 'stop'"}, status=400)


@ensure_csrf_cookie
def sessions_list(request):
    return render(request, "sessions.html")


def live_profile(request):
    global redis_connection_available

    after = request.GET.get("after")
    if after and not re.fullmatch(r"\d+-\d+", after):
        return JsonResponse({"error": "Invalid stream cursor"}, status=400)

    try:
        if request.GET.get("checkpoint") == "1":
            latest = redis_client.xrevrange(TELEMETRY_STREAM, count=1)
            cursor = latest[0][0] if latest else "0-0"
            return JsonResponse({"cursor": cursor})

        if after:
            stream_rows = redis_client.xrevrange(
                TELEMETRY_STREAM,
                max="+",
                min=f"({after}",
                count=MAX_PROFILE_EVENTS,
            )
            stream_rows.reverse()
        else:
            stream_rows = redis_client.xrevrange(
                TELEMETRY_STREAM,
                count=MAX_PROFILE_EVENTS,
            )
            stream_rows.reverse()
        baseline, baseline_sample_count = _baseline_state()
        if baseline.get("status") == "capturing":
            _collect_baseline_windows()
            baseline, baseline_sample_count = _baseline_state()
    except RedisError:
        if redis_connection_available is not False:
            logger.warning("Could not read live proxy telemetry from Redis", exc_info=True)
        redis_connection_available = False
        return JsonResponse(
            {"error": "Telemetry store unavailable", "source_available": False},
            status=503,
        )
    if redis_connection_available is False:
        logger.info("Live proxy telemetry source is available again")
    redis_connection_available = True

    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=15)
    events = []
    latest_cursor = after or "0-0"
    discarded_events = 0

    for event_id, fields in stream_rows:
        latest_cursor = event_id
        try:
            timestamp = datetime.fromisoformat(fields["timestamp"])
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            if not after and timestamp < window_start:
                continue
            event = {
                "id": event_id,
                "timestamp": timestamp.isoformat(),
                "method": fields["method"],
                "uri": fields.get("uri", ""),
                "host": fields.get("host", ""),
                "content_length": (
                    max(0, int(fields["content_length"]))
                    if fields.get("content_length") else None
                ),
                "duration_ms": max(0, int(fields.get("duration_ms", 0))),
                "status": int(fields.get("status", 0)),
                "user_agent": fields.get("user_agent", ""),
                "accept_language": fields.get("accept_language", ""),
            }
        except (KeyError, TypeError, ValueError):
            discarded_events += 1
            continue
        events.append(event)

    if discarded_events:
        logger.warning("Skipped %d malformed events from the proxy telemetry stream", discarded_events)

    features = calculate_features(events)
    count = features["request_count"]
    truncated = len(stream_rows) >= MAX_PROFILE_EVENTS
    burstiness = features["burstiness"] if len(features["intervals"]) else None
    anomaly = {
        "available": False,
        "state": "unavailable",
        "baseline_status": baseline.get("status", "empty"),
        "sample_count": baseline_sample_count,
        "minimum_samples": MIN_BASELINE_WINDOWS,
        "window_size": BASELINE_WINDOW_SIZE,
        "score": None,
        "score_kind": "Isolation Forest decision_function; not a probability",
        "label": None,
    }
    if baseline.get("status") == "trained" and count >= PROFILE_STABILIZATION_REQUESTS:
        try:
            model = _load_isolation_forest(baseline, baseline_sample_count)
            score_window = calculate_features(events[-BASELINE_WINDOW_SIZE:])["vector"]
            result = score_isolation_forest(model, score_window)
        except (TypeError, ValueError):
            logger.exception("Could not score live profile with Isolation Forest")
            return JsonResponse(
                {"error": "Could not score live profile"},
                status=500,
            )
        anomaly.update({
            "available": True,
            "state": result["state"],
            "score": result["score"],
            "label": (
                "Аномальне відхилення"
                if result["state"] == "anomaly"
                else "У межах baseline"
            ),
        })

    return JsonResponse({
        "source_available": True,
        "cursor": latest_cursor,
        "window_seconds": 900 if not after else None,
        "discarded_events": discarded_events,
        "truncated": truncated,
        "request_count": count,
        "duration_seconds": features["duration_seconds"],
        "mean_interval": features["mean_interval"] if features["intervals"] else None,
        "std_interval": features["std_interval"] if features["intervals"] else None,
        "burstiness": burstiness,
        "intervals": features["intervals"],
        "host_entropy": features["host_entropy"],
        "uri_entropy": features["uri_entropy"],
        "unique_hosts": features["num_unique_hosts"],
        "method_counts": features["method_counts"],
        "circadian_counts": features["circadian_counts"],
        "model": {
            "name": "Isolation Forest",
            "confidence": None,
            **anomaly,
            "xgboost": {
                "available": False,
                "reason": "No real labeled training data is available",
            },
        },
        "events": [
            {
                key: event[key]
                for key in (
                    "id", "timestamp", "method", "uri", "host",
                    "content_length", "duration_ms", "status",
                )
            }
            for event in events[-50:][::-1]
        ],
    })


def session_detail(request, session_id):
    s = get_object_or_404(UserSession, session_id=session_id)

    data = {
        "session_id": s.session_id,
        "ftime": s.ftime,
        "fcircadian": s.fcircadian,
        "fmethod": s.fmethod,
        "flen": s.flen,

        "host_entropy": s.host_entropy,
        "num_unique_hosts": s.num_unique_hosts,

        "ua_entropy": s.ua_entropy,
        "num_unique_ua": s.num_unique_ua,

        "uri_entropy": s.uri_entropy,
        "num_unique_uris": s.num_unique_uris,

        "lang_entropy": s.lang_entropy,
        "num_unique_langs": s.num_unique_langs
    }
    data["fcircadian"] = data["fcircadian"] or []
    data["fcircadian_scaled"] = [v * 100 for v in data["fcircadian"]]
    methods = data["fmethod"] or []
    if isinstance(methods, list):
        methods = dict(zip(("GET", "POST", "HEAD", "CONNECT"), methods))
    data["fmethod"] = {
        method: min(max(float(value or 0) * 100, 0), 100)
        for method, value in methods.items()
    }
    data["flen"] = data["flen"] or [0, 0, 0, 0]
    for feature in ("host_entropy", "ua_entropy", "uri_entropy", "lang_entropy"):
        data[feature] = max(float(data[feature] or 0), 0)
        data[f"{feature}_scaled"] = min(data[feature] / 5 * 100, 100)

    return render(request, "detail.html", {"data": data})