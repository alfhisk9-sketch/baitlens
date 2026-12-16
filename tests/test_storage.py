"""
tests/test_storage.py

Unit tests for core/storage.py SQLite scan history store and analytics queries.
"""

from core.storage import (
    clear_scan_history,
    get_daily_scan_counts,
    get_dashboard_summary,
    get_high_risk_incidents,
    get_scan_history,
    get_top_scam_categories,
    init_db,
    save_scan,
)


def test_sqlite_lifecycle_and_analytics(tmp_path) -> None:
    db_file = tmp_path / "baitlens_test.db"
    created_path = init_db(db_file)
    assert created_path.exists()

    save_scan("URL", "Safe", 0, "Safe", confidence=94, target_preview="https://github.com", timestamp="2026-12-15 10:00:00", db_path=db_file)
    save_scan("URL", "High Risk", 65, "Phishing", confidence=88, target_preview="http://evil.xyz", timestamp="2026-12-16 09:00:00", db_path=db_file)
    save_scan("Message", "Likely Scam", 85, "Credential Theft", confidence=95, target_preview="URGENT password verify", timestamp="2026-12-16 10:00:00", db_path=db_file)
    save_scan("Email", "Likely Scam", 95, "Brand Impersonation", confidence=97, target_preview="PayPal spoof.eml", timestamp="2026-12-16 11:00:00", db_path=db_file)

    history = get_scan_history(db_path=db_file)
    assert len(history) == 4
    assert history[0]["target_preview"] == "https://github.com"

    daily = get_daily_scan_counts(db_path=db_file)
    assert daily == [
        {"scan_date": "2026-12-15", "count": 1},
        {"scan_date": "2026-12-16", "count": 3},
    ]

    top_cats = get_top_scam_categories(db_path=db_file)
    assert len(top_cats) == 4

    incidents = get_high_risk_incidents(threshold=61, db_path=db_file)
    assert len(incidents) == 3
    assert incidents[0]["score"] == 95

    summary = get_dashboard_summary(db_path=db_file)
    assert summary["total_scans"] == 4
    assert summary["urls_analyzed"] == 2
    assert summary["messages_analyzed"] == 1
    assert summary["emails_analyzed"] == 1
    assert summary["high_risk_count"] == 3
    assert summary["average_score"] == 61.2

    clear_scan_history(db_path=db_file)
    assert get_scan_history(db_path=db_file) == []
    assert get_dashboard_summary(db_path=db_file)["total_scans"] == 0
