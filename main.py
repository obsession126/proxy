import asyncio
import json
import hashlib
from collections import Counter
from datetime import datetime, timedelta
import numpy as np
import asyncpg
import redis.asyncio as redis
import logging

REDIS_URL = "redis://127.0.0.1:6379"
POSTGRES_DSN = "postgres://postgres:admin@localhost:5433/proxy_logs"

REDIS_LOG_TTL = 31 * 60
PROCESS_INTERVAL = 30 * 60
SESSION_TIMEOUT = 10 * 60
SIMILARITY_THRESHOLD = 0.85  

logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s: %(message)s')

alpha = 0.15

def make_user_id(ip: str, ua: str) -> str:
    key = f"{ip}:{ua}"
    return hashlib.sha256(key.encode()).hexdigest()


def smooth(new, old):
    return [alpha*n + (1-alpha)*o for n, o in zip(new, old)]


def entropy(counter_list: Counter):
    arr = np.array(list(counter_list.values()))
    total = arr.sum()
    if total == 0: return 0
    p = arr / total
    return -np.sum(p * np.log2(p + 1e-9))


def jaccard_similarity(set1, set2):
    if not set1 and not set2:
        return 1.0
    intersection = len(set1 & set2)
    union = len(set1 | set2)
    return intersection / union


def cosine_similarity(vec1, vec2):
    vec1 = np.array(vec1)
    vec2 = np.array(vec2)
    if np.linalg.norm(vec1) == 0 or np.linalg.norm(vec2) == 0:
        return 0.0
    return np.dot(vec1, vec2) / (np.linalg.norm(vec1) * np.linalg.norm(vec2))


async def compute_user_vector(logs: list):
    timestamps = [datetime.fromisoformat(l["timestamp"]) for l in logs]
    methods = [l["method"] for l in logs]
    content_lengths = [int(l.get("content_length") or 0) for l in logs]
    hosts = [l["host"] for l in logs]
    user_agents = [l["user_agent"] for l in logs]
    uris = [l["uri"] for l in logs]
    accept_languages = [l.get("accept_language", "-") for l in logs]

    intervals = np.diff([t.timestamp() for t in timestamps])
    mu_dt = np.mean(intervals) if len(intervals) > 0 else 0
    sigma_dt = np.std(intervals) if len(intervals) > 0 else 0
    burstiness = (sigma_dt - mu_dt) / (sigma_dt + mu_dt) if (sigma_dt + mu_dt) != 0 else 0
    median_dt = np.median(intervals) if len(intervals) > 0 else 0
    min_dt = np.min(intervals) if len(intervals) > 0 else 0
    max_dt = np.max(intervals) if len(intervals) > 0 else 0
    ftime = [mu_dt, sigma_dt, burstiness, median_dt, min_dt, max_dt]

    hours = [t.hour for t in timestamps]
    hour_counts = Counter(hours)
    fcircadian = [hour_counts.get(h, 0) for h in range(24)]
    fcircadian = [v / sum(fcircadian) for v in fcircadian] if sum(fcircadian) > 0 else [0]*24

    method_counts = Counter(methods)
    fmethod = [
        method_counts.get("GET", 0),
        method_counts.get("POST", 0),
        method_counts.get("HEAD", 0),
        method_counts.get("CONNECT", 0),
    ]
    fmethod_sum = sum(fmethod)
    fmethod = [v / fmethod_sum for v in fmethod] if fmethod_sum > 0 else [0]*4

    flen = [
        np.mean(content_lengths) if content_lengths else 0,
        np.std(content_lengths) if content_lengths else 0,
        max(content_lengths) if content_lengths else 0,
        min(content_lengths) if content_lengths else 0,
    ]

    vector = ftime + fcircadian + fmethod + flen + [
        entropy(Counter(hosts)), len(set(hosts)),
        entropy(Counter(user_agents)), len(set(user_agents)),
        entropy(Counter(uris)), len(set(uris)),
        entropy(Counter(accept_languages)), len(set(accept_languages))
    ]

    return vector, ftime, fcircadian, fmethod, flen, \
           entropy(Counter(hosts)), len(set(hosts)), \
           entropy(Counter(user_agents)), len(set(user_agents)), \
           entropy(Counter(uris)), len(set(uris)), \
           entropy(Counter(accept_languages)), len(set(accept_languages))


# --- процесинг ---
async def process_user_logs(redis_conn, pg_pool):
    async for key in redis_conn.scan_iter("logs:*"):
        logs_raw = await redis_conn.lrange(key, 0, -1)
        if not logs_raw:
            continue

        try:
            logs = [json.loads(l) for l in logs_raw]
        except json.JSONDecodeError:
            logging.warning(f"Bad JSON in {key}")
            await redis_conn.delete(key)
            continue


        last_entry = logs[-1]
        ip = last_entry.get("client_ip") or last_entry.get("ip") or last_entry.get("x-forwarded-for") or last_entry.get("remote_addr") or "0.0.0.0"
        ua = last_entry.get("user_agent", "-")
        user_id = make_user_id(ip, ua)

        sessions = []
        current_session = []
        last_ts = None
        session_ips = []

        for l in logs:
            ts = datetime.fromisoformat(l["timestamp"])
            client_ip = l.get("client_ip") or l.get("ip") or l.get("x-forwarded-for") or l.get("remote_addr") or "0.0.0.0"

            if last_ts and (ts - last_ts).total_seconds() > SESSION_TIMEOUT:
                if current_session:
                    sessions.append((current_session, session_ips))
                current_session = []
                session_ips = []

            current_session.append(l)
            if client_ip != "0.0.0.0" and client_ip not in session_ips:
                session_ips.append(client_ip)
            last_ts = ts

        if current_session:
            sessions.append((current_session, session_ips))

        async with pg_pool.acquire() as conn:
            for sess_logs, sess_ips in sessions:
                sess_start = datetime.fromisoformat(sess_logs[0]["timestamp"])
                sess_end = datetime.fromisoformat(sess_logs[-1]["timestamp"])
                total_events = len(sess_logs)

                last_ip = sess_ips[-1] if sess_ips else "0.0.0.0"

                vector, ftime, fcircadian, fmethod, flen, \
                host_entropy, num_unique_hosts, \
                ua_entropy, num_unique_ua, \
                uri_entropy, num_unique_uris, \
                lang_entropy, num_unique_langs = await compute_user_vector(sess_logs)

                row_candidates = await conn.fetch("""
                    SELECT user_id, fvector
                    FROM user_vectors_daily
                    WHERE date=$1
                """, sess_start.date())

                matched_user_id = user_id
                for row in row_candidates:
                    stored_vector = json.loads(row["fvector"])
                    sim = cosine_similarity(vector, stored_vector)
                    if sim >= SIMILARITY_THRESHOLD:
                        matched_user_id = row["user_id"]
                        break

                session_record = await conn.fetchrow("""
                    INSERT INTO user_sessions(
                        user_id, start_ts, end_ts, ips, last_ip, total_events,
                        ftime, fcircadian, fmethod, flen,
                        host_entropy, num_unique_hosts,
                        ua_entropy, num_unique_ua,
                        uri_entropy, num_unique_uris,
                        lang_entropy, num_unique_langs
                    ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
                    RETURNING session_id
                """,
                matched_user_id, sess_start, sess_end, sess_ips, last_ip, total_events,
                ftime, fcircadian, fmethod, flen,
                host_entropy, num_unique_hosts,
                ua_entropy, num_unique_ua,
                uri_entropy, num_unique_uris,
                lang_entropy, num_unique_langs)

                session_id = session_record["session_id"]

                record = await conn.fetchrow("""
                    SELECT * FROM user_vectors_daily
                    WHERE user_id=$1 AND date=$2
                """, matched_user_id, sess_start.date())

                sessions_list = json.loads(record["sessions"]) if record and record.get("sessions") else []
                sessions_list.append({
                    "session_id": session_id,
                    "start_ts": sess_start.isoformat(),
                    "end_ts": sess_end.isoformat(),
                    "ips": sess_ips
                })

                vector_json = json.dumps(vector)

                if record:
                    await conn.execute("""
                    UPDATE user_vectors_daily
                    SET ftime=$3, fcircadian=$4, fmethod=$5, flen=$6,
                        host_entropy=$7, num_unique_hosts=$8,
                        ua_entropy=$9, num_unique_ua=$10,
                        uri_entropy=$11, num_unique_uris=$12,
                        lang_entropy=$13, num_unique_langs=$14,
                        total_events=$15,
                        last_ip=$16,
                        sessions=$17,
                        fvector=$18,
                        updated_at=now()
                    WHERE user_id=$1 AND date=$2
                """, matched_user_id, sess_start.date(),
                    json.dumps(ftime),
                    json.dumps(fcircadian),
                    json.dumps(fmethod),
                    json.dumps(flen),
                    host_entropy, num_unique_hosts,
                    ua_entropy, num_unique_ua,
                    uri_entropy, num_unique_uris,
                    lang_entropy, num_unique_langs,
                    total_events, last_ip,
                    json.dumps(sessions_list),
                    json.dumps(vector))
                else:
                    await conn.execute("""
                        INSERT INTO user_vectors_daily(
                            user_id, date, ftime, fcircadian, fmethod, flen,
                            host_entropy, num_unique_hosts,
                            ua_entropy, num_unique_ua,
                            uri_entropy, num_unique_uris,
                            lang_entropy, num_unique_langs,
                            total_events, last_ip, sessions, fvector
                        ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
                    """, matched_user_id, sess_start.date(),
                        json.dumps(ftime),
                        json.dumps(fcircadian),
                        json.dumps(fmethod),
                        json.dumps(flen),
                        host_entropy, num_unique_hosts,
                        ua_entropy, num_unique_ua,
                        uri_entropy, num_unique_uris,
                        lang_entropy, num_unique_langs,
                        total_events, last_ip,
                        json.dumps(sessions_list),
                        json.dumps(vector))
                    
        await redis_conn.delete(key)
        logging.info(f"Processed user {matched_user_id}, {len(sessions)} sessions")


# --- main ---
async def main():
    redis_conn = redis.from_url(REDIS_URL, decode_responses=True)
    await redis_conn.ping()
    logging.info("Redis connected!")

    pg_pool = await asyncpg.create_pool(dsn=POSTGRES_DSN)
    logging.info("PostgreSQL connected!")

    while True:
        try:
            await process_user_logs(redis_conn, pg_pool)
        except Exception as e:
            logging.error(f"Error processing logs: {e}")
        await asyncio.sleep(PROCESS_INTERVAL)


if __name__ == "__main__":
    asyncio.run(main())