from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple


@dataclass
class LoginAttemptRecord:
    failed_count: int = 0
    locked_until: Optional[datetime] = None
    last_failed_at: Optional[datetime] = None


@dataclass
class SecurityEvent:
    timestamp: datetime
    event_type: str
    username: str
    ip_address: str
    message: str
    failed_count: int = 0
    locked_until: Optional[datetime] = None

    def as_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "username": self.username,
            "ip_address": self.ip_address,
            "message": self.message,
            "failed_count": self.failed_count,
            "locked_until": self.locked_until.isoformat() if self.locked_until else None,
        }


@dataclass
class BruteForceProtector:
    max_failed_attempts: int = 5
    lockout_seconds: int = 60
    attempt_window_seconds: int = 300
    attempts: Dict[Tuple[str, str], LoginAttemptRecord] = field(default_factory=dict)
    events: List[SecurityEvent] = field(default_factory=list)

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    def _key(self, username: str, ip_address: str) -> Tuple[str, str]:
        return username.lower().strip(), ip_address

    def is_locked(self, username: str, ip_address: str) -> Optional[datetime]:
        key = self._key(username, ip_address)
        record = self.attempts.get(key)
        if not record or not record.locked_until:
            return None
        if record.locked_until <= self._now():
            record.locked_until = None
            record.failed_count = 0
            return None
        return record.locked_until

    def register_success(self, username: str, ip_address: str) -> None:
        key = self._key(username, ip_address)
        self.attempts.pop(key, None)
        self._log("SUCCESSFUL_LOGIN", username, ip_address, "Poprawne logowanie, licznik prób wyzerowany.")

    def register_failure(self, username: str, ip_address: str) -> LoginAttemptRecord:
        now = self._now()
        key = self._key(username, ip_address)
        record = self.attempts.setdefault(key, LoginAttemptRecord())

        if record.last_failed_at and now - record.last_failed_at > timedelta(seconds=self.attempt_window_seconds):
            record.failed_count = 0
            record.locked_until = None

        record.failed_count += 1
        record.last_failed_at = now

        if record.failed_count >= self.max_failed_attempts:
            record.locked_until = now + timedelta(seconds=self.lockout_seconds)
            self._log(
                "ACCOUNT_TEMPORARILY_BLOCKED",
                username,
                ip_address,
                f"Przekroczono limit {self.max_failed_attempts} błędnych prób.",
                record.failed_count,
                record.locked_until,
            )
        else:
            self._log(
                "FAILED_LOGIN",
                username,
                ip_address,
                "Nieudana próba logowania.",
                record.failed_count,
                record.locked_until,
            )
        return record

    def register_blocked_attempt(self, username: str, ip_address: str, locked_until: datetime) -> None:
        self._log(
            "BLOCKED_LOGIN_ATTEMPT",
            username,
            ip_address,
            "Próba logowania w trakcie aktywnej blokady.",
            self.attempts.get(self._key(username, ip_address), LoginAttemptRecord()).failed_count,
            locked_until,
        )

    def _log(self, event_type: str, username: str, ip_address: str, message: str, failed_count: int = 0,
             locked_until: Optional[datetime] = None) -> None:
        self.events.append(SecurityEvent(self._now(), event_type, username, ip_address, message, failed_count, locked_until))
        self.events = self.events[-100:]

    def get_events(self) -> List[dict]:
        return [event.as_dict() for event in reversed(self.events)]

    def get_status(self) -> List[dict]:
        now = self._now()
        result = []
        for (username, ip_address), record in self.attempts.items():
            locked = bool(record.locked_until and record.locked_until > now)
            result.append({
                "username": username,
                "ip_address": ip_address,
                "failed_count": record.failed_count,
                "locked": locked,
                "locked_until": record.locked_until.isoformat() if record.locked_until else None,
            })
        return result
