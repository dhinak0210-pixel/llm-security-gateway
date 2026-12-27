from sqlalchemy import desc, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import AuditLog


class AuditLogger:
    """Persists masked-only audit entries to SQLAlchemy (PostgreSQL or SQLite)."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def log(
        self,
        *,
        request_id: str,
        api_key_prefix: str,
        client_id: str,
        action: str,
        reason: str,
        status_code: int,
        latency_ms: float,
        masked_prompt: str,
        masked_reply: str,
    ) -> None:
        entry = AuditLog(
            request_id=request_id,
            api_key_prefix=api_key_prefix,
            client_id=client_id,
            action=action,
            reason=reason,
            status_code=status_code,
            latency_ms=round(latency_ms, 2),
            masked_prompt=masked_prompt,
            masked_reply=masked_reply,
        )
        with self._session_factory() as session:
            session.add(entry)
            session.commit()

    def fetch_recent(self, limit: int = 200) -> list[dict[str, object]]:
        with self._session_factory() as session:
            rows = session.scalars(select(AuditLog).order_by(desc(AuditLog.id)).limit(limit)).all()
        return [
            {
                "id": r.id,
                "request_id": r.request_id,
                "timestamp": r.timestamp.isoformat(),
                "api_key_prefix": r.api_key_prefix,
                "client_id": r.client_id,
                "action": r.action,
                "reason": r.reason,
                "status_code": r.status_code,
                "latency_ms": r.latency_ms,
                "masked_prompt": r.masked_prompt,
                "masked_reply": r.masked_reply,
            }
            for r in rows
        ]
