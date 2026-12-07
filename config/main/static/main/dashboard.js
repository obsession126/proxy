(() => {
    "use strict";

    const POLL_INTERVAL_MS = 750;
    const INTERNAL_HEADER = "X-Session-Guard-Internal";
    const byId = (id) => document.getElementById(id);
    let sessionCursor = null;
    let polling = false;
    let updateGeneration = 0;
    let currentBaselineStatus = "empty";

    function formatNumber(value, digits = 2) {
        if (value === null || value === undefined || !Number.isFinite(Number(value))) return "—";
        return Number(value).toLocaleString("uk-UA", {
            minimumFractionDigits: digits,
            maximumFractionDigits: digits
        });
    }

    function formatDuration(seconds) {
        if (!Number.isFinite(Number(seconds))) return "—";
        const total = Math.max(0, Math.floor(Number(seconds)));
        const hours = Math.floor(total / 3600);
        const minutes = Math.floor((total % 3600) / 60);
        const remainder = total % 60;
        if (hours) return `${hours}:${String(minutes).padStart(2, "0")}:${String(remainder).padStart(2, "0")}`;
        return `${minutes}:${String(remainder).padStart(2, "0")}`;
    }

    function setConnectionState(connected, label) {
        const state = byId("connection-state");
        state.className = `connection-state${connected ? " connected" : " disconnected"}`;
        state.querySelector("span").textContent = label;
    }

    function renderUnavailable() {
        currentBaselineStatus = "unavailable";
        ["request-count", "session-duration", "mean-interval", "std-interval", "burstiness",
            "host-entropy", "uri-entropy", "unique-hosts", "baseline-count", "baseline-minimum"]
            .forEach((id) => { byId(id).textContent = "—"; });
        byId("window-label").textContent = "джерело недоступне";
        byId("waiting-banner").hidden = true;
        byId("interval-count").textContent = "—";
        byId("chart-empty").hidden = false;
        byId("chart-empty").textContent = "Немає доступу до телеметрії.";
        byId("interval-line").setAttribute("points", "");
        byId("interval-axis").replaceChildren();
        byId("baseline-progress").style.width = "0%";
        byId("baseline-progress").parentElement.setAttribute("aria-valuemax", "0");
        byId("baseline-progress").parentElement.setAttribute("aria-valuenow", "0");
        byId("model-state").textContent = "ДЖЕРЕЛО НЕДОСТУПНЕ";
        byId("anomaly-label").textContent = "Профіль не оновлюється.";
        byId("anomaly-score").textContent = "Немає доступу до джерела; оцінка не розраховується.";
        byId("baseline-action").disabled = true;
        byId("method-list").textContent = "Джерело недоступне";
        byId("circadian-chart").replaceChildren();
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.className = "table-empty";
        cell.colSpan = 7;
        cell.textContent = "Джерело телеметрії недоступне.";
        row.append(cell);
        byId("event-rows").replaceChildren(row);
    }

    function renderChart(intervals) {
        const line = byId("interval-line");
        const axis = byId("interval-axis");
        const empty = byId("chart-empty");
        axis.replaceChildren();
        byId("interval-count").textContent = `${intervals.length} інтервалів`;

        if (!intervals.length) {
            line.setAttribute("points", "");
            empty.hidden = false;
            return;
        }

        empty.hidden = true;
        const values = intervals.slice(-80);
        const maximum = Math.max(...values);
        const scale = maximum > 0 ? maximum : 1;
        const points = values.map((value, index) => {
            const x = 52 + (736 * index) / Math.max(values.length - 1, 1);
            const y = 180 - (Math.min(value, scale) / scale) * 156;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
        });
        line.setAttribute("points", points.join(" "));

        [0, scale / 3, (scale * 2) / 3, scale].forEach((value, index) => {
            const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
            label.setAttribute("x", "4");
            label.setAttribute("y", String(183 - index * 52));
            label.textContent = formatNumber(value, 1);
            axis.append(label);
        });
    }

    function renderMethods(methodCounts, total) {
        const list = byId("method-list");
        list.replaceChildren();
        const methods = Object.entries(methodCounts || {});
        if (!methods.length || !total) {
            const empty = document.createElement("span");
            empty.className = "empty-inline";
            empty.textContent = "Очікування трафіку";
            list.append(empty);
            return;
        }

        methods.forEach(([method, count]) => {
            const row = document.createElement("div");
            row.className = "method-row";
            const label = document.createElement("span");
            label.className = "method-name";
            label.textContent = method;
            const track = document.createElement("span");
            track.className = "method-track";
            const fill = document.createElement("i");
            fill.style.width = `${(Number(count) / total) * 100}%`;
            track.append(fill);
            const value = document.createElement("span");
            value.className = "method-count";
            value.textContent = `${Number(count).toLocaleString("uk-UA")} / ${formatNumber((Number(count) / total) * 100, 1)}%`;
            row.append(label, track, value);
            list.append(row);
        });
    }

    function renderCircadian(counts) {
        const chart = byId("circadian-chart");
        chart.replaceChildren();
        const maximum = Math.max(0, ...counts);
        counts.forEach((count, hour) => {
            const bar = document.createElement("i");
            bar.className = "hour-bar";
            bar.style.height = `${maximum ? Math.max(3, (count / maximum) * 100) : 0}%`;
            bar.title = `${String(hour).padStart(2, "0")}:00 UTC · ${count} запитів`;
            chart.append(bar);
        });
    }

    function renderEvents(events) {
        const body = byId("event-rows");
        body.replaceChildren();
        if (!events.length) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");
            cell.className = "table-empty";
            cell.colSpan = 7;
            cell.textContent = "0 подій / Очікування трафіку з проксі…";
            row.append(cell);
            body.append(row);
            return;
        }

        events.forEach((event) => {
            const row = document.createElement("tr");
            const date = new Date(event.timestamp);
            const values = [
                Number.isNaN(date.getTime()) ? event.timestamp : date.toLocaleTimeString("uk-UA"),
                event.method,
                event.host || "—",
                event.uri || (event.method === "CONNECT" ? "TLS tunnel (path encrypted)" : "—"),
                event.content_length === null ? "—" : Number(event.content_length).toLocaleString("uk-UA"),
                formatNumber(event.duration_ms, 1),
                String(event.status || "—")
            ];
            values.forEach((value, index) => {
                const cell = document.createElement("td");
                if (index === 1) cell.className = "method-cell";
                if (index === 3) cell.className = "uri-cell";
                if (index === 6) cell.className = "status-cell";
                cell.textContent = value;
                row.append(cell);
            });
            body.append(row);
        });
    }

    function renderProfile(data) {
        const count = Number(data.request_count) || 0;
        byId("request-count").textContent = count.toLocaleString("uk-UA");
        byId("session-duration").textContent = count ? formatDuration(data.duration_seconds) : "—";
        byId("mean-interval").textContent = formatNumber(data.mean_interval);
        byId("std-interval").textContent = formatNumber(data.std_interval);
        byId("burstiness").textContent = formatNumber(data.burstiness);
        byId("host-entropy").textContent = formatNumber(data.host_entropy);
        byId("uri-entropy").textContent = formatNumber(data.uri_entropy);
        byId("unique-hosts").textContent = Number(data.unique_hosts || 0).toLocaleString("uk-UA");
        byId("window-label").textContent = data.window_seconds === null ? "від останнього скидання" : "останні 15 хвилин";
        byId("waiting-banner").hidden = count > 0;

        renderAnomaly(data.model, data.source_available);

        renderChart(data.intervals || []);
        renderMethods(data.method_counts, count);
        renderCircadian(data.circadian_counts || []);
        renderEvents(data.events || []);
        byId("truncation-note").hidden = !data.truncated;
        byId("last-updated").textContent = `ОНОВЛЕНО ${new Date().toLocaleTimeString("uk-UA")}`;
    }

    function renderAnomaly(model, sourceAvailable) {
        const samples = Number(model.sample_count) || 0;
        const minimum = Number(model.minimum_samples) || 0;
        const baselineStatus = model.baseline_status || model.state;
        currentBaselineStatus = baselineStatus;
        const progressValue = minimum ? Math.min(samples / minimum, 1) * 100 : 0;
        byId("baseline-count").textContent = String(samples);
        byId("baseline-minimum").textContent = String(minimum);
        byId("baseline-progress").style.width = `${progressValue}%`;
        const progress = byId("baseline-progress").parentElement;
        progress.setAttribute("aria-valuemax", String(minimum));
        progress.setAttribute("aria-valuenow", String(Math.min(samples, minimum)));

        const statusLabels = {
            empty: "BASELINE НЕ НАВЧЕНО",
            capturing: "ЗБІР BASELINE",
            trained: "ISOLATION FOREST ГОТОВИЙ"
        };
        byId("model-state").textContent = statusLabels[baselineStatus] || "МОДЕЛЬ НЕДОСТУПНА";
        byId("baseline-action").disabled = !sourceAvailable;
        byId("baseline-action").textContent = baselineStatus === "capturing"
            ? "Завершити збір і навчити"
            : baselineStatus === "trained"
                ? "Зібрати baseline заново"
                : "Почати збір baseline";

        if (baselineStatus === "capturing") {
            byId("anomaly-label").textContent = "Збір активний: виконуй звичайні дії через проксі.";
        } else if (model.available) {
            byId("anomaly-label").textContent = model.label;
        } else if (baselineStatus === "trained") {
            byId("anomaly-label").textContent = `Для оцінки потрібно щонайменше ${model.window_size} запитів у поточному профілі.`;
        } else {
            byId("anomaly-label").textContent = "Збери baseline із реального звичайного трафіку.";
        }

        byId("anomaly-score").textContent = model.available
            ? `Decision score: ${formatNumber(model.score, 4)} · від’ємне значення означає outlier; це не ймовірність.`
            : "Isolation Forest виявляє відхилення від baseline; score не є ймовірністю.";
    }

    async function poll() {
        if (polling) return;
        polling = true;
        const requestGeneration = updateGeneration;
        const query = sessionCursor ? `?after=${encodeURIComponent(sessionCursor)}` : "";
        try {
            const response = await fetch(`/api/live-profile/${query}`, {
                cache: "no-store",
                headers: { [INTERNAL_HEADER]: "1" }
            });
            const data = await response.json();
            if (!response.ok || !data.source_available) {
                throw new Error(data.error || `HTTP ${response.status}`);
            }
            if (requestGeneration === updateGeneration) {
                renderProfile(data);
                setConnectionState(true, "REDIS STREAM LIVE");
                byId("source-error").hidden = true;
                byId("reset-session").disabled = false;
            }
        } catch (error) {
            setConnectionState(false, "ДЖЕРЕЛО НЕДОСТУПНЕ");
            renderUnavailable();
            byId("truncation-note").hidden = true;
            byId("source-error").textContent = `Не вдалося прочитати Redis Stream: ${error.message}. Метрики не оновлюються.`;
            byId("source-error").hidden = false;
            byId("reset-session").disabled = true;
        } finally {
            polling = false;
            window.setTimeout(poll, POLL_INTERVAL_MS);
        }
    }

    function csrfToken() {
        const match = document.cookie.match(/(?:^|; )csrftoken=([^;]*)/);
        return match ? decodeURIComponent(match[1]) : "";
    }

    byId("baseline-action").addEventListener("click", async () => {
        const button = byId("baseline-action");
        const action = currentBaselineStatus === "capturing" ? "stop" : "start";
        if (action === "start" && currentBaselineStatus === "trained"
            && !window.confirm("Це замінить поточний baseline. Продовжити?")) {
            return;
        }
        button.disabled = true;
        try {
            const response = await fetch("/api/anomaly-baseline/", {
                method: "POST",
                cache: "no-store",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRFToken": csrfToken(),
                    [INTERNAL_HEADER]: "1"
                },
                body: JSON.stringify({ action })
            });
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.error || `HTTP ${response.status}`);
            }
            byId("source-error").hidden = true;
            await poll();
        } catch (error) {
            byId("anomaly-label").textContent = error.message;
            button.disabled = false;
        }
    });

    byId("reset-session").addEventListener("click", async () => {
        const button = byId("reset-session");
        button.disabled = true;
        try {
            const response = await fetch("/api/live-profile/?checkpoint=1", {
                cache: "no-store",
                headers: { [INTERNAL_HEADER]: "1" }
            });
            const data = await response.json();
            if (!response.ok || typeof data.cursor !== "string") {
                throw new Error(data.error || `HTTP ${response.status}`);
            }
            updateGeneration += 1;
            sessionCursor = data.cursor;
            byId("window-label").textContent = "від останнього скидання";
        } catch (error) {
            byId("source-error").textContent = `Не вдалося скинути профіль: ${error.message}`;
            byId("source-error").hidden = false;
        } finally {
            button.disabled = false;
        }
    });

    poll();
})();
