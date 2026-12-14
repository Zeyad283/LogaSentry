from datetime import datetime, timedelta
from logsentry import detect_brute_force, detect_password_spraying


def test_brute_force_detected_within_window():
    base_time = datetime(2026, 12, 1, 10, 0, 0)
    records = [
        {"timestamp": base_time + timedelta(seconds=i * 15), "username": "admin", "ip": "192.168.1.200", "status": "FAILED"}
        for i in range(5)
    ]
    flagged = detect_brute_force(records, threshold=5, window_minutes=2)
    assert "192.168.1.200" in flagged


def test_slow_failures_not_flagged():
    base_time = datetime(2026, 12, 1, 10, 0, 0)
    records = [
        {"timestamp": base_time + timedelta(minutes=i * 15), "username": "guest", "ip": "10.0.0.99", "status": "FAILED"}
        for i in range(5)
    ]
    flagged = detect_brute_force(records, threshold=5, window_minutes=2)
    assert "10.0.0.99" not in flagged


def test_password_spraying_detected():
    base_time = datetime(2026, 12, 1, 10, 0, 0)
    users = ["ahmed", "sara", "omar"]
    records = [
        {"timestamp": base_time, "username": u, "ip": "172.16.0.55", "status": "FAILED"}
        for u in users
    ]
    flagged = detect_password_spraying(records, user_threshold=3)
    assert "172.16.0.55" in flagged