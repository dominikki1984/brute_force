from __future__ import annotations

import hashlib
import secrets
from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .security import BruteForceProtector

app = FastAPI(title="Brute Force Login Protection Demo", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

protector = BruteForceProtector(max_failed_attempts=5, lockout_seconds=60, attempt_window_seconds=300)

# Konto demonstracyjne: admin / Admin123!
USERS = {
    "admin": hashlib.sha256("Admin123!".encode()).hexdigest(),
    "student": hashlib.sha256("Student123!".encode()).hexdigest(),
}


class LoginRequest(BaseModel):
    username: str
    password: str


def client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def verify_password(username: str, password: str) -> bool:
    expected_hash = USERS.get(username.lower().strip())
    if not expected_hash:
        return False
    provided_hash = hashlib.sha256(password.encode()).hexdigest()
    return secrets.compare_digest(expected_hash, provided_hash)


@app.post("/api/login")
def login(data: LoginRequest, request: Request):
    ip_address = client_ip(request)
    locked_until = protector.is_locked(data.username, ip_address)
    if locked_until:
        protector.register_blocked_attempt(data.username, ip_address, locked_until)
        raise HTTPException(
            status_code=429,
            detail={
                "message": "Zbyt wiele nieudanych prób. Logowanie czasowo zablokowane.",
                "locked_until": locked_until.isoformat(),
            },
        )

    if verify_password(data.username, data.password):
        protector.register_success(data.username, ip_address)
        return {"message": "Logowanie poprawne", "username": data.username}

    record = protector.register_failure(data.username, ip_address)
    if record.locked_until:
        raise HTTPException(
            status_code=429,
            detail={
                "message": "Przekroczono limit prób. Konto/IP czasowo zablokowane.",
                "locked_until": record.locked_until.isoformat(),
            },
        )
    raise HTTPException(
        status_code=401,
        detail={"message": "Nieprawidłowy login lub hasło", "failed_count": record.failed_count},
    )


@app.get("/api/security/events")
def security_events():
    return {"events": protector.get_events()}


@app.get("/api/security/status")
def security_status():
    return {"status": protector.get_status()}


@app.post("/api/security/reset")
def reset_demo_state():
    protector.attempts.clear()
    protector.events.clear()
    return {"message": "Stan demonstracyjny wyczyszczony"}
