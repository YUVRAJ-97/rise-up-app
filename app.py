import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import pandas as pd
import hashlib
import hmac
import secrets
import json
import os

from datetime import date, timedelta, datetime
from pathlib import Path


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="RISE UP",
    page_icon="🚀",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==========================================
# DATABASE & BACKUP CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("RISE_UP_DB_PATH", BASE_DIR / "rise_up.db"))
BACKUP_DIR = Path(os.environ.get("RISE_UP_BACKUP_DIR", BASE_DIR / "backups"))


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_database():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            active INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    session_cols = [row[1] for row in cur.execute("PRAGMA table_info(auth_sessions)").fetchall()]
    if "active" not in session_cols:
        cur.execute("ALTER TABLE auth_sessions ADD COLUMN active INTEGER DEFAULT 1")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            points INTEGER NOT NULL,
            done INTEGER DEFAULT 0,
            target_date TEXT,
            user_id INTEGER
        )
    """)

    columns = [row[1] for row in cur.execute("PRAGMA table_info(targets)").fetchall()]
    if "target_date" not in columns:
        cur.execute("ALTER TABLE targets ADD COLUMN target_date TEXT")
    if "user_id" not in columns:
        cur.execute("ALTER TABLE targets ADD COLUMN user_id INTEGER")

    cur.execute("""
        UPDATE targets
        SET target_date = ?
        WHERE target_date IS NULL
    """, (date.today().isoformat(),))

    conn.commit()
    conn.close()


def claim_orphaned_targets_for_user(user_id):
    """Re-attaches any targets whose user_id is NULL or points to a deleted user."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        UPDATE targets
        SET user_id = ?
        WHERE user_id IS NULL
           OR user_id NOT IN (SELECT id FROM users)
    """, (user_id,))
    claimed = cur.rowcount
    conn.commit()
    conn.close()
    return claimed


def export_user_backup_json(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, full_name, email, created_at FROM users WHERE id = ?", (user_id,))
    user_row = cur.fetchone()
    cur.execute("""
        SELECT name, points, done, target_date
        FROM targets
        WHERE user_id = ?
        ORDER BY target_date ASC, id ASC
    """, (user_id,))
    target_rows = cur.fetchall()
    conn.close()

    payload = {
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "user": {
            "email": user_row[2] if user_row else None,
            "full_name": user_row[1] if user_row else None,
        },
        "targets": [
            {
                "name": r[0],
                "points": int(r[1]),
                "done": int(r[2] or 0),
                "target_date": r[3],
            }
            for r in target_rows
        ],
    }
    return json.dumps(payload, indent=2)


def write_auto_backup(user_id):
    try:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        backup_file = BACKUP_DIR / f"user_{user_id}_latest.json"
        backup_file.write_text(export_user_backup_json(user_id), encoding="utf-8")
    except Exception:
        pass


def restore_user_backup_json(user_id, raw_json):
    data = json.loads(raw_json)
    targets = data.get("targets", [])
    if not isinstance(targets, list):
        return 0

    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT name, points, done, target_date FROM targets WHERE user_id = ?", (user_id,))
    existing = set(cur.fetchall())

    inserted = 0
    for item in targets:
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        points = int(item.get("points", 10))
        done = 1 if int(item.get("done", 0)) else 0
        t_date = item.get("target_date") or date.today().isoformat()

        key = (name, points, done, t_date)
        if key in existing:
            continue

        cur.execute("""
            INSERT INTO targets (name, points, done, target_date, user_id)
            VALUES (?, ?, ?, ?, ?)
        """, (name, points, done, t_date, user_id))
        existing.add(key)
        inserted += 1

    conn.commit()
    conn.close()
    write_auto_backup(user_id)
    return inserted


init_database()


# ==========================================
# PASSWORD SECURITY
# ==========================================

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200000)
    return salt.hex(), password_hash.hex()


def verify_password(password, salt, saved_hash):
    _, new_hash = hash_password(password, bytes.fromhex(salt))
    return hmac.compare_digest(new_hash, saved_hash)


# ==========================================
# PERSISTENT LOGIN SYSTEM
# ==========================================

COOKIE_NAME = "rise_up_auth_token"
STORAGE_KEY = "rise_up_session_token"


def _set_device_auth_storage(token):
    if token:
        js_body = f"""
            const tok = {token!r};
            try {{
                document.cookie = "{COOKIE_NAME}=" + encodeURIComponent(tok) + "; max-age=315360000; path=/; SameSite=Lax";
            }} catch (e) {{}}
            try {{
                targetWin.localStorage.setItem("{STORAGE_KEY}", tok);
            }} catch (e) {{}}
            try {{
                const url = new URL(targetWin.location.href);
                if (url.searchParams.get("session") !== tok) {{
                    url.searchParams.set("session", tok);
                    targetWin.history.replaceState({{}}, "", url.toString());
                }}
            }} catch (e) {{}}
        """
    else:
        js_body = f"""
            try {{
                document.cookie = "{COOKIE_NAME}=; max-age=0; path=/; SameSite=Lax";
            }} catch (e) {{}}
            try {{
                targetWin.localStorage.removeItem("{STORAGE_KEY}");
            }} catch (e) {{}}
            try {{
                const url = new URL(targetWin.location.href);
                if (url.searchParams.has("session")) {{
                    url.searchParams.delete("session");
                    targetWin.history.replaceState({{}}, "", url.toString());
                }}
            }} catch (e) {{}}
        """

    components.html(
        f"""
        <script>
        (function() {{
            const targets = [window.parent, window.top, window];
            for (const targetWin of targets) {{
                try {{
                    if (!targetWin || !targetWin.document) continue;
                    const document = targetWin.document;
                    {js_body}
                    break;
                }} catch (e) {{}}
            }}
        }})();
        </script>
        """,
        height=0,
    )


def _inject_localstorage_restore_script():
    if st.session_state.get("_ls_restore_attempted"):
        return
    st.session_state["_ls_restore_attempted"] = True

    components.html(
        f"""
        <script>
        (function() {{
            const key = "{STORAGE_KEY}";
            const targets = [window.parent, window.top, window];
            for (const targetWin of targets) {{
                try {{
                    if (!targetWin || !targetWin.localStorage || !targetWin.location) continue;
                    const saved = targetWin.localStorage.getItem(key);
                    const url = new URL(targetWin.location.href);
                    if (saved && url.searchParams.get("session") !== saved) {{
                        url.searchParams.set("session", saved);
                        targetWin.location.replace(url.toString());
                        break;
                    }}
                }} catch (e) {{}}
            }}
        }})();
        </script>
        """,
        height=0,
    )


def create_persistent_session(user_id):
    token = secrets.token_urlsafe(32)
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE auth_sessions SET active = 0 WHERE user_id = ?", (user_id,))
    cur.execute("""
        INSERT INTO auth_sessions (token, user_id, created_at, active)
        VALUES (?, ?, ?, 1)
    """, (token, user_id, date.today().isoformat()))
    conn.commit()
    conn.close()

    st.session_state.session_token = token
    st.session_state["_ls_restore_attempted"] = False
    st.query_params["session"] = token
    _set_device_auth_storage(token)
    return token


def restore_persistent_session():
    token = st.query_params.get("session")
    if not token:
        try:
            token = st.context.cookies.get(COOKIE_NAME)
        except Exception:
            token = None
    if not token:
        return None

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT u.id, u.full_name, s.token
        FROM auth_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND s.active = 1
    """, (token,))
    row = cur.fetchone()
    conn.close()

    if row:
        st.session_state.session_token = row[2]
        st.query_params["session"] = row[2]
        return row[0], row[1]
    return None


def revoke_persistent_session():
    token = st.session_state.get("session_token") or st.query_params.get("session")
    user_id = st.session_state.get("user_id")

    conn = get_connection()
    cur = conn.cursor()
    if token:
        cur.execute("UPDATE auth_sessions SET active = 0 WHERE token = ?", (token,))
    if user_id:
        cur.execute("UPDATE auth_sessions SET active = 0 WHERE user_id = ?", (user_id,))
    conn.commit()
    conn.close()

    try:
        del st.query_params["session"]
    except KeyError:
        pass

    st.session_state.session_token = None
    st.session_state["_ls_restore_attempted"] = False
    _set_device_auth_storage(None)


# ==========================================
# SESSION INITIALIZATION
# ==========================================

for k, default in [("user_id", None), ("user_name", None), ("session_token", None)]:
    if k not in st.session_state:
        st.session_state[k] = default

if st.session_state.user_id is None:
    restored = restore_persistent_session()
    if restored:
        st.session_state.user_id, st.session_state.user_name = restored


# ==========================================
# HEADER & AUTH
# ==========================================

st.markdown(
    """
    <h1 style="text-align:center;">🚀 RISE UP</h1>
    <h4 style="text-align:center; color:#38bdf8;">PLAN TONIGHT. CONQUER TOMORROW.</h4>
    <hr>
    """,
    unsafe_allow_html=True
)


def register_user(name, email, password):
    conn = get_connection()
    cur = conn.cursor()
    salt, password_hash = hash_password(password)
    try:
        cur.execute("""
            INSERT INTO users (full_name, email, password_salt, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (name.strip(), email.strip().lower(), salt, password_hash, date.today().isoformat()))
        user_id = cur.lastrowid
        conn.commit()
        conn.close()
        claim_orphaned_targets_for_user(user_id)
        return True, "Account created successfully!", user_id
    except sqlite3.IntegrityError:
        conn.close()
        return False, "This email is already registered.", None


def login_user(email, password):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT id, full_name, password_salt, password_hash
        FROM users
        WHERE email = ?
    """, (email.strip().lower(),))
    user = cur.fetchone()
    conn.close()

    if user:
        user_id, name, salt, saved_hash = user
        if verify_password(password, salt, saved_hash):
            claim_orphaned_targets_for_user(user_id)
            st.session_state.user_id = user_id
            st.session_state.user_name = name
            create_persistent_session(user_id)
            return True
    return False


def logout():
    revoke_persistent_session()
    st.session_state.user_id = None
    st.session_state.user_name = None
    st.rerun()


if st.session_state.user_id is None:
    _inject_localstorage_restore_script()
    login_tab, signup_tab = st.tabs(["🔐 Login", "✨ Create Account"])

    with login_tab:
        with st.form("login_form"):
            email = st.text_input("Email address")
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Login"):
                if login_user(email, password):
                    st.success("Login successful!")
                    st.rerun()
                else:
                    st.error("Incorrect email or password.")

    with signup_tab:
        with st.form("signup_form"):
            name = st.text_input("Your full name")
            email = st.text_input("Email address", key="signup_email")
            password = st.text_input("Create password", type="password")
            confirm_password = st.text_input("Confirm password", type="password")
            if st.form_submit_button("Create Account"):
                if not name.strip():
                    st.error("Please enter your name.")
                elif "@" not in email or "." not in email:
                    st.error("Please enter a valid email.")
                elif len(password) < 8:
                    st.error("Password must contain at least 8 characters.")
                elif password != confirm_password:
                    st.error("Passwords do not match.")
                else:
                    success, message, new_user_id = register_user(name, email, password)
                    if success:
                        st.session_state.user_id = new_user_id
                        st.session_state.user_name = name.strip()
                        create_persistent_session(new_user_id)
                        st.success(message)
                        st.rerun()
                    else:
                        st.error(message)
    st.stop()


# ==========================================
# DASHBOARD & BACKUP CONTROLS
# ==========================================

user_id = st.session_state.user_id
user_name = st.session_state.user_name
today = date.today()
today_string = today.isoformat()
tomorrow = today + timedelta(days=1)
tomorrow_string = tomorrow.isoformat()


def execute_query(query, params=(), mutate=False):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(query, params)
    result = cur.fetchall()
    conn.commit()
    conn.close()
    if mutate:
        write_auto_backup(user_id)
    return result


with st.sidebar:
    st.title("🚀 RISE UP")
    st.write(f"Welcome, **{user_name}**!")
    st.caption(f"DB: `{DB_PATH}`")
    st.divider()

    st.download_button(
        "💾 Download Account Backup (JSON)",
        data=export_user_backup_json(user_id).encode("utf-8"),
        file_name=f"rise_up_backup_{today_string}.json",
        mime="application/json",
    )

    uploaded_backup = st.file_uploader("♻️ Restore Backup (JSON)", type=["json"])
    if uploaded_backup is not None and st.button("Restore Targets"):
        try:
            added = restore_user_backup_json(user_id, uploaded_backup.getvalue().decode("utf-8"))
            st.success(f"Restored {added} target(s).")
            st.rerun()
        except Exception as exc:
            st.error(f"Could not restore backup: {exc}")

    st.divider()
    if st.button("🚪 Logout"):
        logout()


st.header("🎯 Plan Your Targets")
plan_for_option = st.radio("Plan target for", ["Tomorrow", "Today", "Custom Date"], index=0, horizontal=True)
if plan_for_option == "Tomorrow":
    planned_date = tomorrow
elif plan_for_option == "Today":
    planned_date = today
else:
    planned_date = st.date_input("Select target date", value=tomorrow, key="planned_custom_date")

with st.form("target_form", clear_on_submit=True):
    target = st.text_input(f"Enter your target for {planned_date.strftime('%d %b %Y')}")
    points = st.number_input("Assign points", min_value=1, max_value=100, value=10)
    if st.form_submit_button("➕ Add Target"):
        if target.strip():
            execute_query("""
                INSERT INTO targets (name, points, done, target_date, user_id)
                VALUES (?, ?, 0, ?, ?)
            """, (target.strip(), int(points), planned_date.isoformat(), user_id), mutate=True)
            st.success("Target saved!")
            st.rerun()
        else:
            st.warning("Please enter a target.")

st.divider()
st.header("📋 Today's Targets")
tasks = execute_query("""
    SELECT id, name, points, done
    FROM targets
    WHERE target_date = ? AND user_id = ?
    ORDER BY id
""", (today_string, user_id))

total = earned = completed = 0
for task_id, name, points, saved_done in tasks:
    total += points
    col1, col2, col3 = st.columns([5, 1, 1])
    with col1:
        done = st.checkbox(f"{name} ({points} points)", value=bool(saved_done), key=f"task_{task_id}")
    if int(done) != saved_done:
        execute_query("UPDATE targets SET done = ? WHERE id = ? AND user_id = ?", (int(done), task_id, user_id), mutate=True)
        st.rerun()
    with col2:
        with st.popover("✏️ Edit"):
            with st.form(f"edit_{task_id}"):
                new_name = st.text_input("Target name", value=name)
                new_points = st.number_input("Points", min_value=1, value=int(points))
                if st.form_submit_button("Save Changes"):
                    execute_query("UPDATE targets SET name = ?, points = ? WHERE id = ? AND user_id = ?", (new_name, new_points, task_id, user_id), mutate=True)
                    st.rerun()
    with col3:
        if st.button("🗑️", key=f"delete_{task_id}"):
            execute_query("DELETE FROM targets WHERE id = ? AND user_id = ?", (task_id, user_id), mutate=True)
            st.rerun()
    if done:
        earned += points
        completed += 1

if total > 0:
    st.metric("Achievement", f"{(earned / total) * 100:.1f}%")

st.divider()
st.header("📚 Complete Target History")
all_history = execute_query("""
    SELECT target_date, name, points, done
    FROM targets
    WHERE user_id = ?
    ORDER BY target_date DESC, id DESC
""", (user_id,))
if all_history:
    history_df = pd.DataFrame(all_history, columns=["Date", "Target", "Points", "Completed"])
    history_df["Completed"] = history_df["Completed"].apply(lambda x: "Yes" if x else "No")
    st.dataframe(history_df, use_container_width=True, hide_index=True)
