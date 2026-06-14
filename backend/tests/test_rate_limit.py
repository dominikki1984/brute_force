from fastapi.testclient import TestClient

from app.main import app, protector

client = TestClient(app)


def setup_function():
    protector.attempts.clear()
    protector.events.clear()


def test_successful_login_resets_counter():
    for _ in range(2):
        response = client.post("/api/login", json={"username": "admin", "password": "bad"})
        assert response.status_code == 401

    response = client.post("/api/login", json={"username": "admin", "password": "Admin123!"})
    assert response.status_code == 200
    assert protector.get_status() == []


def test_lockout_after_five_failed_attempts():
    for _ in range(4):
        response = client.post("/api/login", json={"username": "admin", "password": "bad"})
        assert response.status_code == 401

    response = client.post("/api/login", json={"username": "admin", "password": "bad"})
    assert response.status_code == 429
    assert "locked_until" in response.json()["detail"]


def test_blocked_login_even_with_correct_password():
    for _ in range(5):
        client.post("/api/login", json={"username": "admin", "password": "bad"})

    response = client.post("/api/login", json={"username": "admin", "password": "Admin123!"})
    assert response.status_code == 429
