import os

import pandas as pd
import streamlit as st
from sqlalchemy import desc, select

from app.auth import verify_password
from app.db.models import AdminUser, APIKey, AuditLog
from app.db.session import build_engine, build_session_factory, init_schema

st.set_page_config(page_title="LLM Security Gateway Admin", layout="wide")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./gateway.db")


@st.cache_resource
def _get_session_factory():
    engine = build_engine(DATABASE_URL)
    init_schema(engine)
    return build_session_factory(engine)


SessionFactory = _get_session_factory()


def _check_login(username: str, password: str) -> bool:
    with SessionFactory() as session:
        user = session.scalar(select(AdminUser).where(AdminUser.username == username))
    if user is None or not user.is_active:
        return False
    return verify_password(password, user.password_hash)


def _render_login() -> None:
    st.title("LLM Security Gateway — Admin Login")
    st.caption("Create an admin user with: `python -m app.cli create-admin --username admin`")
    with st.form("admin_login"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")
    if submitted:
        if _check_login(username, password):
            st.session_state["authenticated"] = True
            st.session_state["username"] = username
            st.rerun()
        else:
            st.error("Invalid username or password.")


if not st.session_state.get("authenticated", False):
    _render_login()
    st.stop()

with st.sidebar:
    st.write(f"Signed in as **{st.session_state.get('username', 'admin')}**")
    if st.button("Sign out"):
        st.session_state.clear()
        st.rerun()

st.title("LLM Security Gateway Admin Dashboard")

with SessionFactory() as session:
    logs = session.scalars(select(AuditLog).order_by(desc(AuditLog.id)).limit(1000)).all()
    keys = session.scalars(select(APIKey).order_by(desc(APIKey.id))).all()

tab_metrics, tab_logs, tab_keys = st.tabs(["Overview", "Audit Logs (Masked)", "API Keys"])

with tab_metrics:
    if not logs:
        st.info("No audit entries yet. Send requests to `POST /v1/chat/completions`.")
    else:
        df = pd.DataFrame(
            [
                {
                    "timestamp": r.timestamp,
                    "action": r.action,
                    "reason": r.reason,
                    "status_code": r.status_code,
                    "latency_ms": r.latency_ms,
                }
                for r in logs
            ]
        )
        total = len(df)
        blocked = int((df["action"] == "block").sum())
        masked = int((df["action"] == "mask").sum())
        p50 = float(df["latency_ms"].quantile(0.50))
        p95 = float(df["latency_ms"].quantile(0.95))

        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Total Requests", total)
        c2.metric("Blocked", blocked)
        c3.metric("Masked", masked)
        c4.metric("P50 Latency (ms)", f"{p50:.1f}")
        c5.metric("P95 Latency (ms)", f"{p95:.1f}")

        st.subheader("Actions Breakdown")
        st.bar_chart(df["action"].value_counts())

        st.subheader("Top Block / Mask Reasons")
        non_clean = df[df["action"] != "allow"]
        if non_clean.empty:
            st.write("No blocked or masked requests recorded.")
        else:
            st.bar_chart(non_clean["reason"].value_counts().head(10))

with tab_logs:
    if not logs:
        st.info("Audit log table is empty.")
    else:
        log_rows = [
            {
                "id": r.id,
                "request_id": r.request_id,
                "timestamp": r.timestamp.isoformat(),
                "api_key_prefix": r.api_key_prefix,
                "client_id": r.client_id,
                "action": r.action,
                "status_code": r.status_code,
                "latency_ms": r.latency_ms,
                "reason": r.reason,
                "masked_prompt": r.masked_prompt,
                "masked_reply": r.masked_reply,
            }
            for r in logs
        ]
        st.dataframe(pd.DataFrame(log_rows), use_container_width=True)

with tab_keys:
    st.caption(
        "Plaintext keys are never stored. Manage keys via CLI: "
        "`python -m app.cli create-key --label <name>` / `revoke-key --prefix <prefix>`."
    )
    if not keys:
        st.info("No API keys registered yet.")
    else:
        key_rows = [
            {
                "prefix": k.prefix,
                "label": k.label,
                "rate_limit_override": k.rate_limit_requests,
                "active": k.is_active,
                "created_at": k.created_at.isoformat(),
            }
            for k in keys
        ]
        st.dataframe(pd.DataFrame(key_rows), use_container_width=True)
