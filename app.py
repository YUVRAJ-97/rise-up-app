import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import pandas as pd
import hashlib
import hmac
import secrets

from datetime import date, datetime, timedelta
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
# DATABASE CONNECTION & PERSISTENT SESSION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "rise_up.db"
LOCAL_SESSION_FILE = BASE_DIR / ".rise_up_session_token"


def get_connection():
    return sqlite3.connect(DB_PATH)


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
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            points INTEGER NOT NULL,
            done INTEGER DEFAULT 0,
            target_date TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Add missing columns to older databases.
    columns = [
        row[1]
        for row in cur.execute(
            "PRAGMA table_info(targets)"
        ).fetchall()
    ]

    if "target_date" not in columns:
        cur.execute(
            "ALTER TABLE targets ADD COLUMN target_date TEXT"
        )

    if "user_id" not in columns:
        cur.execute(
            "ALTER TABLE targets ADD COLUMN user_id INTEGER"
        )

    cur.execute("""
        UPDATE targets
        SET target_date = ?
        WHERE target_date IS NULL
    """, (date.today().isoformat(),))

    conn.commit()
    conn.close()


init_database()


def execute_query(query, params=()):

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(query, params)
    result = cur.fetchall()
    conn.commit()
    conn.close()
    return result


def write_local_session_token(token: str | None):
    try:
        if token:
            LOCAL_SESSION_FILE.write_text(token, encoding="utf-8")
        elif LOCAL_SESSION_FILE.exists():
            LOCAL_SESSION_FILE.unlink()
    except OSError:
        pass


def read_local_session_token() -> str | None:
    try:
        if LOCAL_SESSION_FILE.exists():
            val = LOCAL_SESSION_FILE.read_text(encoding="utf-8").strip()
            return val or None
    except OSError:
        pass
    return None


def create_persistent_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.utcnow().isoformat()
    execute_query(
        """
        INSERT INTO user_sessions (token, user_id, created_at, last_used_at)
        VALUES (?, ?, ?, ?)
        """,
        (token, user_id, now, now)
    )
    st.query_params["session"] = token
    write_local_session_token(token)
    return token


def restore_session_from_token(token: str | None):
    if not token:
        return None
    rows = execute_query(
        """
        SELECT s.user_id, u.full_name
        FROM user_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token,)
    )
    if not rows:
        return None

    user_id, full_name = rows[0]
    execute_query(
        """
        UPDATE user_sessions
        SET last_used_at = ?
        WHERE token = ?
        """,
        (datetime.utcnow().isoformat(), token)
    )
    return user_id, full_name


def revoke_persistent_session(token: str | None):
    if token:
        execute_query(
            "DELETE FROM user_sessions WHERE token = ?",
            (token,)
        )
    if "session" in st.query_params:
        del st.query_params["session"]
    write_local_session_token(None)


# ==========================================
# PASSWORD SECURITY
# ==========================================

def hash_password(password, salt=None):

    if salt is None:
        salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )

    return salt.hex(), password_hash.hex()


def verify_password(password, salt, saved_hash):

    _, new_hash = hash_password(
        password,
        bytes.fromhex(salt)
    )

    return hmac.compare_digest(
        new_hash,
        saved_hash
    )


# ==========================================
# SESSION INITIALIZATION (PERSISTENT)
# ==========================================

if "user_id" not in st.session_state:
    st.session_state.user_id = None

if "user_name" not in st.session_state:
    st.session_state.user_name = None

if "session_token" not in st.session_state:
    st.session_state.session_token = None

if st.session_state.user_id is None:
    query_token = st.query_params.get("session")
    if isinstance(query_token, list):
        query_token = query_token[0] if query_token else None

    candidate_token = query_token or read_local_session_token()
    restored = restore_session_from_token(candidate_token)
    if restored:
        restored_id, restored_name = restored
        st.session_state.user_id = restored_id
        st.session_state.user_name = restored_name
        st.session_state.session_token = candidate_token
        if not query_token:
            st.query_params["session"] = candidate_token


# ==========================================
# HIGH-CONTRAST COLOURFUL THEME
# ==========================================

st.markdown("""
<style>

/* BASE APP & CONTRAST */
.stApp {
    background: linear-gradient(160deg, #0b132b 0%, #16213e 55%, #1f1b4d 100%);
    color: #f8fafc;
}

section[data-testid="stSidebar"] {
    background: #0f172a;
    border-right: 1px solid rgba(148, 163, 184, 0.25);
}

section[data-testid="stSidebar"] * {
    color: #f8fafc !important;
}

h1, h2, h3, h4, label, .stMarkdown p, .stCheckbox label span {
    color: #f8fafc !important;
}

/* HERO BANNER */
.hero-banner {
    background: linear-gradient(90deg, #2563eb 0%, #7c3aed 50%, #db2777 100%);
    padding: 20px 24px;
    border-radius: 14px;
    text-align: center;
    border: 1px solid rgba(255, 255, 255, 0.2);
    margin-bottom: 22px;
}

.hero-banner h1 {
    margin: 0;
    font-size: 2.3rem;
    font-weight: 800;
    color: #ffffff !important;
}

.hero-banner p {
    margin: 6px 0 0 0;
    font-size: 0.98rem;
    font-weight: 700;
    letter-spacing: 1.5px;
    color: #fef08a;
}

/* SECTION PILLS */
.section-pill {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    margin-bottom: 6px;
    color: #0f172a;
}

.pill-cyan { background: #38bdf8; }
.pill-emerald { background: #34d399; }
.pill-amber { background: #fbbf24; }
.pill-violet { background: #c4b5fd; }
.pill-rose { background: #fda4af; }

/* METRIC CARDS */
div[data-testid="stMetric"] {
    background: #131c36;
    border: 1px solid #334155;
    border-top: 4px solid #38bdf8;
    border-radius: 12px;
    padding: 14px 18px;
}

div[data-testid="stMetricLabel"] {
    color: #cbd5e1 !important;
    font-weight: 600;
}

div[data-testid="stMetricValue"] {
    color: #ffffff !important;
    font-weight: 800;
}

/* FORMS & INPUTS (ALWAYS CRISP WHITE BOXES + DARK TEXT) */
div[data-testid="stForm"] {
    background: #131c36;
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 18px;
}

.stTextInput input,
.stNumberInput input,
.stTextArea textarea,
.stDateInput input,
div[data-baseweb="input"] input {
    background-color: #ffffff !important;
    color: #0f172a !important;
    -webkit-text-fill-color: #0f172a !important;
    border-radius: 8px !important;
    font-weight: 500 !important;
}

.stSelectbox div[data-baseweb="select"] > div,
.stDateInput div[data-baseweb="input"] {
    background-color: #ffffff !important;
    color: #0f172a !important;
    border-radius: 8px !important;
}

.stSelectbox span,
.stSelectbox div[data-baseweb="select"] * {
    color: #0f172a !important;
}

.stTextInput input::placeholder,
.stNumberInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #475569 !important;
    opacity: 1 !important;
}

/* POPOVER & BUTTONS */
div[data-testid="stPopover"] > button {
    background: #1e293b !important;
    color: #f8fafc !important;
    border: 1px solid #64748b !important;
    border-radius: 8px !important;
}

.stButton > button,
.stFormSubmitButton > button,
.stDownloadButton > button {
    background: linear-gradient(90deg, #0ea5e9 0%, #6366f1 100%) !important;
    color: #ffffff !important;
    border: none !important;
    border-radius: 9px !important;
    font-weight: 700 !important;
}

/* TABS */
button[data-baseweb="tab"] {
    color: #cbd5e1 !important;
    font-weight: 700 !important;
}

button[data-baseweb="tab"][aria-selected="true"] {
    color: #38bdf8 !important;
}

/* PROGRESS BAR */
div[data-testid="stProgress"] > div > div > div > div {
    background: linear-gradient(90deg, #22c55e 0%, #06b6d4 100%) !important;
}

/* NIGHTLY WORKFLOW BOXES */
.workflow-panel {
    background: #131c36;
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 16px 18px;
    margin-bottom: 12px;
}

.tomorrow-chip {
    background: #1e293b;
    border-left: 4px solid #fbbf24;
    padding: 8px 12px;
    border-radius: 8px;
    margin-bottom: 8px;
    color: #f8fafc;
}

/* FOOTER */
.footer-box {
    text-align: center;
    padding: 20px;
    background: #131c36;
    border: 1px solid #334155;
    border-radius: 14px;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# HEADER
# ==========================================

st.markdown(
    """
    <div class="hero-banner">
        <h1>🚀 RISE UP</h1>
        <p>PLAN TONIGHT. CONQUER TOMORROW.</p>
    </div>
    """,
    unsafe_allow_html=True
)


# ==========================================
# REGISTRATION
# ==========================================

def register_user(name, email, password):

    conn = get_connection()
    cur = conn.cursor()

    salt, password_hash = hash_password(password)

    try:

        cur.execute("""
            INSERT INTO users
            (full_name, email, password_salt,
             password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            name.strip(),
            email.strip().lower(),
            salt,
            password_hash,
            date.today().isoformat()
        ))

        conn.commit()
        conn.close()

        return True, "Account created successfully!"

    except sqlite3.IntegrityError:

        conn.close()

        return False, "This email is already registered."


# ==========================================
# LOGIN
# ==========================================

def login_user(email, password):

    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        SELECT id, full_name, password_salt,
               password_hash
        FROM users
        WHERE email = ?
    """, (email.strip().lower(),))

    user = cur.fetchone()

    conn.close()

    if user:

        user_id, name, salt, saved_hash = user

        if verify_password(
            password,
            salt,
            saved_hash
        ):

            st.session_state.user_id = user_id
            st.session_state.user_name = name
            st.session_state.session_token = create_persistent_session(user_id)

            return True

    return False


# ==========================================
# LOGOUT
# ==========================================

def logout():

    revoke_persistent_session(st.session_state.get("session_token"))
    st.session_state.user_id = None
    st.session_state.user_name = None
    st.session_state.session_token = None

    st.rerun()


# ==========================================
# LOGIN / SIGNUP SCREEN
# ==========================================

if st.session_state.user_id is None:

    left_col, right_col = st.columns([1.1, 1], gap="large")

    # --------------------------------------
    # LEFT: MOTIVATIONAL STAIRS OF SUCCESS
    # --------------------------------------
    with left_col:

        stairs_html = """
        <!DOCTYPE html>
        <html>
        <head>
        <style>
            body {
                margin: 0;
                padding: 4px;
                background: transparent;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                color: #f8fafc;
            }
            .card {
                background: #131c36;
                border: 1px solid #334155;
                border-radius: 16px;
                padding: 16px;
                text-align: center;
            }
            .title {
                margin: 0 0 10px 0;
                font-size: 1.2rem;
                font-weight: 800;
                color: #38bdf8;
            }
            .quote {
                margin-top: 10px;
                padding: 10px 14px;
                background: #1e293b;
                border-left: 4px solid #facc15;
                border-radius: 8px;
                color: #fef08a;
                font-style: italic;
                font-size: 0.92rem;
            }
        </style>
        </head>
        <body>
            <div class="card">
                <div class="title">Every Step Counts</div>
                <svg viewBox="0 0 520 340" width="100%" xmlns="http://www.w3.org/2000/svg">
                    <defs>
                        <linearGradient id="sunGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                            <stop offset="0%" stop-color="#fef08a"/>
                            <stop offset="100%" stop-color="#f97316"/>
                        </linearGradient>
                    </defs>

                    <circle cx="435" cy="64" r="32" fill="url(#sunGrad)"/>
                    <line x1="452" y1="112" x2="452" y2="38" stroke="#f8fafc" stroke-width="4" stroke-linecap="round"/>
                    <polygon points="452,41 500,56 452,71" fill="#22c55e"/>
                    <text x="458" y="60" fill="#ffffff" font-size="11" font-weight="bold">GOAL</text>

                    <rect x="35" y="275" width="90" height="55" rx="6" fill="#0284c7"/>
                    <text x="80" y="308" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="bold">PLAN</text>

                    <rect x="125" y="232" width="90" height="98" rx="6" fill="#4f46e5"/>
                    <text x="170" y="286" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="bold">FOCUS</text>

                    <rect x="215" y="189" width="90" height="141" rx="6" fill="#7c3aed"/>
                    <text x="260" y="264" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="bold">ACTION</text>

                    <rect x="305" y="146" width="90" height="184" rx="6" fill="#db2777"/>
                    <text x="350" y="242" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="bold">GROWTH</text>

                    <rect x="395" y="103" width="95" height="227" rx="6" fill="#f59e0b"/>
                    <text x="442" y="220" text-anchor="middle" fill="#0f172a" font-size="12" font-weight="bold">SUCCESS</text>

                    <g transform="translate(212, 108)">
                        <circle cx="48" cy="14" r="11" fill="#fde68a"/>
                        <path d="M 38 11 Q 48 0 59 11 Q 52 7 38 11 Z" fill="#0f172a"/>
                        <path d="M 40 28 L 58 30 L 50 68 L 32 64 Z" fill="#f8fafc"/>
                        <polygon points="49,30 53,30 51,50" fill="#ef4444"/>
                        <path d="M 42 33 L 24 52" stroke="#f8fafc" stroke-width="7" stroke-linecap="round"/>
                        <path d="M 55 34 L 78 20" stroke="#f8fafc" stroke-width="7" stroke-linecap="round"/>
                        <circle cx="79" cy="19" r="4" fill="#fde68a"/>
                        <path d="M 35 66 L 14 96 L 0 124" fill="none" stroke="#38bdf8" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
                        <path d="M 47 67 L 68 58 L 92 80" fill="none" stroke="#34d399" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
                        <ellipse cx="3" cy="127" rx="8" ry="4" fill="#f8fafc"/>
                        <ellipse cx="97" cy="83" rx="9" ry="4.5" fill="#facc15"/>
                    </g>
                </svg>
                <div class="quote">
                    "Success is not a giant leap—it is the courage to take the next step every single day."
                </div>
            </div>
        </body>
        </html>
        """

        components.html(stairs_html, height=445, scrolling=False)

    # --------------------------------------
    # RIGHT: LOGIN & SIGNUP FORMS
    # --------------------------------------
    with right_col:

        st.markdown("<h2>Welcome to RISE UP</h2>", unsafe_allow_html=True)
        st.write("Build discipline. Track progress. Achieve your goals.")

        login_tab, signup_tab = st.tabs([
            "🔐 Login",
            "✨ Create Account"
        ])

        with login_tab:

            st.subheader("Login to your account")

            with st.form("login_form"):

                email = st.text_input("Email address")
                password = st.text_input("Password", type="password")
                login_button = st.form_submit_button("Login")

                if login_button:
                    if login_user(email, password):
                        st.success("Login successful!")
                        st.rerun()
                    else:
                        st.error("Incorrect email or password.")

        with signup_tab:

            st.subheader("Create your RISE UP account")

            with st.form("signup_form"):

                name = st.text_input("Your full name")
                email = st.text_input("Email address", key="signup_email")
                password = st.text_input("Create password", type="password")
                confirm_password = st.text_input("Confirm password", type="password")
                signup_button = st.form_submit_button("Create Account")

                if signup_button:

                    if not name.strip():
                        st.error("Please enter your name.")
                    elif "@" not in email or "." not in email:
                        st.error("Please enter a valid email.")
                    elif len(password) < 8:
                        st.error("Password must contain at least 8 characters.")
                    elif password != confirm_password:
                        st.error("Passwords do not match.")
                    else:
                        success, message = register_user(name, email, password)
                        if success:
                            st.success(message)
                            st.info("You can now log in using your account.")
                        else:
                            st.error(message)

    st.stop()


# ==========================================
# AUTHENTICATED USER DASHBOARD
# ==========================================

user_id = st.session_state.user_id
user_name = st.session_state.user_name

today = date.today()
tomorrow = today + timedelta(days=1)
today_string = today.isoformat()
tomorrow_string = tomorrow.isoformat()


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    st.title("🚀 RISE UP")

    st.markdown(
        f"""
        <div style="background:#1e293b; border-left:4px solid #38bdf8; padding:12px; border-radius:8px; margin-bottom:12px;">
            <div style="font-size:0.8rem; color:#94a3b8;">Logged in as</div>
            <div style="font-size:1.15rem; font-weight:800; color:#ffffff;">{user_name}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.write(f"📅 **Today:** {today.strftime('%d %B %Y')}")
    st.write(f"🌙 **Planning For:** {tomorrow.strftime('%d %B %Y')}")

    st.divider()

    st.success("Stay signed in enabled.")

    if st.button("🚪 Logout"):
        logout()


# ==========================================
# CHECKBOX CALLBACK
# ==========================================

def toggle_target_done(task_id: int, uid: int, state_key: str):
    new_done = int(bool(st.session_state.get(state_key, False)))
    execute_query(
        """
        UPDATE targets
        SET done = ?
        WHERE id = ? AND user_id = ?
        """,
        (new_done, task_id, uid)
    )


# ==========================================
# NIGHTLY WORKFLOW: REVIEW TODAY + PLAN TOMORROW
# ==========================================

st.markdown('<span class="section-pill pill-emerald">Nightly Routine</span>', unsafe_allow_html=True)
st.header("🌙 Check Today's Targets & Plan Tomorrow")
st.caption(
    f"Review what you finished for **{today.strftime('%d %B %Y')}** and simultaneously add targets for **{tomorrow.strftime('%d %B %Y')}**."
)

review_col, plan_col = st.columns([1.2, 1], gap="large")

# ------------------------------------------
# LEFT: TODAY'S TARGETS (CHECKBOX REVIEW)
# ------------------------------------------
with review_col:

    st.subheader(f"📋 Today's Targets ({today.strftime('%d %b')})")

    tasks = execute_query("""
        SELECT id, name, points, done
        FROM targets
        WHERE target_date = ?
        AND user_id = ?
        ORDER BY id
    """, (today_string, user_id))

    total = 0
    earned = 0
    completed = 0

    if tasks:

        for task_id, name, points, saved_done in tasks:

            checkbox_key = f"task_{task_id}"
            if checkbox_key not in st.session_state:
                st.session_state[checkbox_key] = bool(saved_done)

            total += points
            col1, col2, col3 = st.columns([5, 1.2, 1])

            with col1:
                done = st.checkbox(
                    f"{name} ({points} points)",
                    key=checkbox_key,
                    on_change=toggle_target_done,
                    args=(task_id, user_id, checkbox_key)
                )

            with col2:
                with st.popover("✏️ Edit"):
                    with st.form(f"edit_{task_id}"):
                        new_name = st.text_input("Target name", value=name)
                        new_points = st.number_input("Points", min_value=1, value=int(points))
                        if st.form_submit_button("Save Changes"):
                            execute_query(
                                """
                                UPDATE targets
                                SET name = ?, points = ?
                                WHERE id = ? AND user_id = ?
                                """,
                                (new_name, new_points, task_id, user_id)
                            )
                            st.session_state[checkbox_key] = bool(saved_done)
                            st.rerun()

            with col3:
                if st.button("🗑️", key=f"delete_{task_id}"):
                    execute_query(
                        """
                        DELETE FROM targets
                        WHERE id = ? AND user_id = ?
                        """,
                        (task_id, user_id)
                    )
                    st.session_state.pop(checkbox_key, None)
                    st.rerun()

            if done:
                earned += points
                completed += 1

    else:

        st.info("No targets scheduled for today yet. Add targets for tomorrow on the right!")

# ------------------------------------------
# RIGHT: PLAN TARGETS FOR TOMORROW
# ------------------------------------------
with plan_col:

    st.subheader(f"🎯 Plan for Tomorrow ({tomorrow.strftime('%d %b')})")

    with st.form("target_form", clear_on_submit=True):

        target = st.text_input(
            f"Target for {tomorrow.strftime('%d %B %Y')}",
            placeholder="e.g., Revise notes & solve 20 problems"
        )

        points = st.number_input(
            "Assign points",
            min_value=1,
            max_value=100,
            value=10
        )

        add = st.form_submit_button("➕ Add Target for Tomorrow")

        if add:
            if target.strip():
                execute_query(
                    """
                    INSERT INTO targets
                    (name, points, done, target_date, user_id)
                    VALUES (?, ?, 0, ?, ?)
                    """,
                    (target.strip(), int(points), tomorrow_string, user_id)
                )
                st.success(f"Saved for {tomorrow.strftime('%d %b %Y')}!")
                st.rerun()
            else:
                st.warning("Please enter a target.")

    tomorrow_tasks = execute_query("""
        SELECT id, name, points
        FROM targets
        WHERE target_date = ?
        AND user_id = ?
        ORDER BY id
    """, (tomorrow_string, user_id))

    if tomorrow_tasks:
        st.markdown(f"**Queued for Tomorrow ({len(tomorrow_tasks)}):**")
        for t_id, t_name, t_points in tomorrow_tasks:
            t_col1, t_col2 = st.columns([5, 1])
            with t_col1:
                st.markdown(
                    f'<div class="tomorrow-chip">🌙 <strong>{t_name}</strong> ({t_points} pts)</div>',
                    unsafe_allow_html=True
                )
            with t_col2:
                if st.button("🗑️", key=f"del_tmw_{t_id}"):
                    execute_query(
                        "DELETE FROM targets WHERE id = ? AND user_id = ?",
                        (t_id, user_id)
                    )
                    st.rerun()


# ==========================================
# DAILY PERFORMANCE
# ==========================================

st.divider()

st.markdown('<span class="section-pill pill-amber">Scoreboard</span>', unsafe_allow_html=True)
st.header("🏆 Daily Performance")

if total > 0:

    percentage = (earned / total) * 100

    col1, col2, col3 = st.columns(3)
    col1.metric("Total Points", total)
    col2.metric("Earned Points", earned)
    col3.metric("Achievement", f"{percentage:.1f}%")

    st.progress(percentage / 100)
    st.write(f"Completed Tasks: **{completed}/{len(tasks)}**")

else:

    st.info("Add targets to see your performance.")


# ==========================================
# CALENDAR HISTORY
# ==========================================

st.divider()

st.markdown('<span class="section-pill pill-violet">History</span>', unsafe_allow_html=True)
st.header("📅 Calendar History")

selected_date = st.date_input("Choose a date", value=today)
selected_date_string = selected_date.isoformat()

calendar_tasks = execute_query("""
    SELECT name, points, done
    FROM targets
    WHERE target_date = ?
    AND user_id = ?
    ORDER BY id
""", (selected_date_string, user_id))

st.subheader(f"Targets for {selected_date.strftime('%d %B %Y')}")

if calendar_tasks:

    calendar_total = 0
    calendar_earned = 0

    for name, points, done in calendar_tasks:
        status = "✅ Completed" if done else "⏳ Pending"
        st.write(f"**{name}** | {points} points | {status}")
        calendar_total += points
        if done:
            calendar_earned += points

    col1, col2 = st.columns(2)
    col1.metric("Total Points", calendar_total)
    col2.metric("Earned Points", calendar_earned)

else:

    st.info("No targets found for this date.")


# ==========================================
# MONTHLY PERFORMANCE
# ==========================================

st.divider()

st.markdown('<span class="section-pill pill-cyan">Monthly</span>', unsafe_allow_html=True)
st.header("📊 Monthly Performance")

monthly_date = st.date_input(
    "Select month",
    value=today.replace(day=1),
    key="monthly_date"
)

selected_month = monthly_date.strftime("%Y-%m")

monthly_data = execute_query("""
    SELECT
        COUNT(*),
        SUM(points),
        SUM(CASE WHEN done = 1 THEN points ELSE 0 END),
        SUM(CASE WHEN done = 1 THEN 1 ELSE 0 END)
    FROM targets
    WHERE substr(target_date, 1, 7) = ?
    AND user_id = ?
""", (selected_month, user_id))[0]

monthly_count = monthly_data[0] or 0
monthly_total = monthly_data[1] or 0
monthly_earned = monthly_data[2] or 0
monthly_completed = monthly_data[3] or 0

st.subheader(monthly_date.strftime("%B %Y"))

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Targets", monthly_count)
col2.metric("Total Points", monthly_total)
col3.metric("Earned Points", monthly_earned)
col4.metric("Completed Targets", monthly_completed)

if monthly_total > 0:
    monthly_percentage = (monthly_earned / monthly_total) * 100
    st.write(f"Monthly Achievement: **{monthly_percentage:.1f}%**")
    st.progress(monthly_percentage / 100)
else:
    st.info("No monthly records available.")


# ==========================================
# MONTHLY CHART
# ==========================================

st.subheader("Monthly Daily Progress")

daily_data = execute_query("""
    SELECT
        target_date,
        COUNT(*),
        SUM(CASE WHEN done = 1 THEN 1 ELSE 0 END)
    FROM targets
    WHERE substr(target_date, 1, 7) = ?
    AND user_id = ?
    GROUP BY target_date
    ORDER BY target_date
""", (selected_month, user_id))

if daily_data:
    chart_df = pd.DataFrame(
        daily_data,
        columns=["Date", "Total Targets", "Completed Targets"]
    )
    st.bar_chart(chart_df.set_index("Date"), color=["#38bdf8", "#34d399"])
else:
    st.info("No chart data available.")


# ==========================================
# YEARLY PERFORMANCE
# ==========================================

st.divider()

st.markdown('<span class="section-pill pill-rose">Yearly</span>', unsafe_allow_html=True)
st.header("📈 Yearly Performance")

years_data = execute_query("""
    SELECT DISTINCT substr(target_date, 1, 4)
    FROM targets
    WHERE user_id = ?
    AND target_date IS NOT NULL
    ORDER BY 1 DESC
""", (user_id,))

available_years = [int(row[0]) for row in years_data if row[0]]
if today.year not in available_years:
    available_years.insert(0, today.year)

selected_year = st.selectbox("Select year", available_years)

yearly_data = execute_query("""
    SELECT
        COUNT(*),
        SUM(points),
        SUM(CASE WHEN done = 1 THEN points ELSE 0 END),
        SUM(CASE WHEN done = 1 THEN 1 ELSE 0 END)
    FROM targets
    WHERE substr(target_date, 1, 4) = ?
    AND user_id = ?
""", (str(selected_year), user_id))[0]

yearly_count = yearly_data[0] or 0
yearly_total = yearly_data[1] or 0
yearly_earned = yearly_data[2] or 0
yearly_completed = yearly_data[3] or 0

st.subheader(f"Performance Report - {selected_year}")

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Targets", yearly_count)
col2.metric("Total Points", yearly_total)
col3.metric("Earned Points", yearly_earned)
col4.metric("Completed Targets", yearly_completed)

if yearly_total > 0:
    yearly_percentage = (yearly_earned / yearly_total) * 100
    st.write(f"Yearly Achievement: **{yearly_percentage:.1f}%**")
    st.progress(yearly_percentage / 100)
else:
    st.info("No yearly records available.")


# ==========================================
# YEARLY MONTH-WISE CHART
# ==========================================

st.subheader("Yearly Month-wise Performance")

yearly_month_data = execute_query("""
    SELECT
        CAST(substr(target_date, 6, 2) AS INTEGER),
        SUM(points),
        SUM(CASE WHEN done = 1 THEN points ELSE 0 END)
    FROM targets
    WHERE substr(target_date, 1, 4) = ?
    AND user_id = ?
    GROUP BY substr(target_date, 6, 2)
    ORDER BY substr(target_date, 6, 2)
""", (str(selected_year), user_id))

if yearly_month_data:
    month_names = [
        "", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    ]
    yearly_chart = pd.DataFrame([
        {
            "Month": month_names[month],
            "Total Points": total_points or 0,
            "Earned Points": earned_points or 0
        }
        for month, total_points, earned_points in yearly_month_data
    ])
    st.bar_chart(yearly_chart.set_index("Month"), color=["#f59e0b", "#22c55e"])
else:
    st.info("No yearly chart data available.")


# ==========================================
# COMPLETE TARGET HISTORY
# ==========================================

st.divider()

st.markdown('<span class="section-pill pill-emerald">Archive</span>', unsafe_allow_html=True)
st.header("📚 Complete Target History")

all_history = execute_query("""
    SELECT
        target_date,
        name,
        points,
        done
    FROM targets
    WHERE user_id = ?
    ORDER BY target_date DESC, id DESC
""", (user_id,))

if all_history:
    history_df = pd.DataFrame(
        all_history,
        columns=["Date", "Target", "Points", "Completed"]
    )
    history_df["Completed"] = history_df["Completed"].apply(
        lambda x: "Yes" if x else "No"
    )

    st.dataframe(history_df, use_container_width=True, hide_index=True)

    st.download_button(
        "📥 Download My History (CSV)",
        history_df.to_csv(index=False).encode("utf-8"),
        file_name="rise_up_my_history.csv",
        mime="text/csv"
    )
else:
    st.info("Your target history is empty.")


# ===================================================
# FOOTER
# ===================================================

st.divider()

st.markdown("""
<div class="footer-box">
    <h3>Believe in Yourself. RISE UP! 🚀</h3>
    <p style="color:#38bdf8; margin-bottom:0;">
        Your goals. Your discipline. Your success.
    </p>
</div>
""", unsafe_allow_html=True)
