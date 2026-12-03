import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOG_PATH = Path(__file__).parent / "data" / "Threat_Log.json"
WINDOW = timedelta(minutes=5)
THRESHOLD = 5


def analyze(events):
    failures = sorted(
        (datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")), event["source_ip"])
        for event in events
        if event["event_type"] == "login" and event["outcome"] == "failure"
    )
    windows = defaultdict(deque)
    alerts = []
    for timestamp, ip in failures:
        window = windows[ip]
        while window and timestamp - window[0] > WINDOW:
            window.popleft()
        previous_count = len(window)
        window.append(timestamp)
        if previous_count == THRESHOLD - 1:
            alerts.append({
                "source_ip": ip,
                "failed_logins": len(window),
                "window_minutes": 5,
                "first_failure": window[0].isoformat(),
                "detected_at": timestamp.isoformat(),
                "recommended_response": "Review sign-in activity and consider rate limiting",
            })
    return alerts


def summarize():
    with LOG_PATH.open(encoding="utf-8") as source:
        events = json.load(source)
    return {"events_reviewed": len(events), "alerts": analyze(events)}


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))

