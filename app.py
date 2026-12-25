import streamlit as st
import sqlite3
import pandas as pd
import hashlib
import hmac
import secrets

from datetime import date, datetime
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
# DATABASE CONNECTION
# ==========================================

DB_PATH = Path(__file__).resolve().parent / "rise_up.db"


def get_connection():
    return sqlite3.connect(DB_PATH)


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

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
# SESSION INITIALIZATION
# ==========================================

if "user_id" not in st.session_state:
    st.session_state.user_id = None

if "user_name" not in st.session_state:
    st.session_state.user_name = None


# ==========================================
# COLOURFUL MODERN THEME
# ==========================================

st.markdown("""
<style>

/* GLOBAL BACKGROUND */
.stApp {
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 35%, #312e81 65%, #0f172a 100%);
    color: #f8fafc;
}

/* SIDEBAR */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #1e1b4b 0%, #0f172a 100%);
    border-right: 1px solid rgba(255, 255, 255, 0.12);
}

section[data-testid="stSidebar"] * {
    color: #f1f5f9 !important;
}

/* HEADINGS */
h1, h2, h3 {
    color: #ffffff !important;
}

/* HERO BANNER */
.hero-banner {
    background: linear-gradient(90deg, #ec4899 0%, #8b5cf6 50%, #06b6d4 100%);
    padding: 20px 24px;
    border-radius: 16px;
    text-align: center;
    box-shadow: 0 10px 25px rgba(139, 92, 246, 0.35);
    margin-bottom: 24px;
}

.hero-banner h1 {
    margin: 0;
    font-size: 2.5rem;
    font-weight: 800;
    letter-spacing: 1px;
    color: #ffffff !important;
}

.hero-banner p {
    margin: 6px 0 0 0;
    font-size: 1rem;
    font-weight: 600;
    letter-spacing: 2px;
    color: #fef08a;
}

/* SECTION CARDS / CONTAINERS */
.section-badge {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 1px;
    text-transform: uppercase;
    margin-bottom: 6px;
    color: #ffffff;
}

.badge-pink { background: linear-gradient(90deg, #ec4899, #f43f5e); }
.badge-cyan { background: linear-gradient(90deg, #06b6d4, #3b82f6); }
.badge-green { background: linear-gradient(90deg, #10b981, #14b8a6); }
.badge-amber { background: linear-gradient(90deg, #f59e0b, #f97316); }
.badge-purple { background: linear-gradient(90deg, #8b5cf6, #a855f7); }

/* METRIC CARDS */
div[data-testid="stMetric"] {
    background: linear-gradient(135deg, rgba(255, 255, 255, 0.12), rgba(255, 255, 255, 0.05));
    border: 1px solid rgba(255, 255, 255, 0.18);
    border-radius: 14px;
    padding: 16px 20px;
    box-shadow: 0 6px 18px rgba(0, 0, 0, 0.25);
    transition: transform 0.2s ease, border-color 0.2s ease;
}

div[data-testid="stMetric"]:hover {
    transform: translateY(-2px);
    border-color: #38bdf8;
}

div[data-testid="stMetricLabel"] {
    color: #cbd5e1 !important;
    font-weight: 600;
}

div[data-testid="stMetricValue"] {
    color: #38bdf8 !important;
    font-weight: 800;
}

/* FORM & INPUT VISIBILITY */
div[data-testid="stForm"] {
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(255, 255, 255, 0.16);
    border-radius: 16px;
    padding: 20px;
    backdrop-filter: blur(8px);
}

.stTextInput input,
.stNumberInput input,
.stTextArea textarea,
.stDateInput input {
    background-color: #ffffff !important;
    color: #0f172a !important;
    -webkit-text-fill-color: #0f172a !important;
    border-radius: 8px !important;
}

.stSelectbox div[data-baseweb="select"] {
    background-color: #ffffff !important;
    color: #0f172a !important;
    border-radius: 8px !important;
}

.stTextInput input::placeholder,
.stNumberInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #64748b !important;
    opacity: 1 !important;
}

/* BUTTONS */
.stButton > button,
.stFormSubmitButton > button,
.stDownloadButton > button {
    background: linear-gradient(90deg, #6366f1 0%, #ec4899 100%) !important;
    color: #ffffff !important;
    border: none !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
    padding: 0.5rem 1.2rem !important;
    box-shadow: 0 4px 14px rgba(236, 72, 153, 0.35);
    transition: transform 0.15s ease, box-shadow 0.15s ease;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover,
.stDownloadButton > button:hover {
    transform: translateY(-1px);
    box-shadow: 0 6px 20px rgba(99, 102, 241, 0.5);
}

/* TASK ROW */
.task-card {
    background: rgba(255, 255, 255, 0.08);
    border-left: 4px solid #38bdf8;
    border-radius: 10px;
    padding: 8px 14px;
    margin-bottom: 8px;
}

/* PROGRESS BAR */
div[data-testid="stProgress"] > div > div > div > div {
    background: linear-gradient(90deg, #10b981 0%, #06b6d4 50%, #ec4899 100%) !important;
}

/* TABS */
button[data-baseweb="tab"] {
    color: #cbd5e1 !important;
    font-weight: 600 !important;
}

button[data-baseweb="tab"][aria-selected="true"] {
    color: #38bdf8 !important;
}

/* LOGIN ILLUSTRATION CARD */
.stairs-card {
    background: linear-gradient(160deg, rgba(30, 41, 59, 0.92) 0%, rgba(49, 46, 129, 0.88) 100%);
    border: 1px solid rgba(255, 255, 255, 0.18);
    border-radius: 20px;
    padding: 24px;
    text-align: center;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
}

.quote-box {
    margin-top: 14px;
    padding: 12px 16px;
    background: linear-gradient(90deg, rgba(236, 72, 153, 0.2), rgba(6, 182, 212, 0.2));
    border-left: 4px solid #facc15;
    border-radius: 10px;
    font-style: italic;
    color: #fef08a;
    font-size: 0.98rem;
}

/* FOOTER */
.footer-box {
    text-align: center;
    padding: 22px;
    background: linear-gradient(90deg, rgba(99, 102, 241, 0.2), rgba(236, 72, 153, 0.2), rgba(6, 182, 212, 0.2));
    border-radius: 16px;
    border: 1px solid rgba(255, 255, 255, 0.14);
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

            return True

    return False


# ==========================================
# LOGOUT
# ==========================================

def logout():

    st.session_state.user_id = None
    st.session_state.user_name = None

    st.rerun()


# ==========================================
# LOGIN / SIGNUP SCREEN
# ==========================================

if st.session_state.user_id is None:

    left_col, right_col = st.columns([1.15, 1], gap="large")

    # --------------------------------------
    # LEFT: MOTIVATIONAL STAIRS OF SUCCESS
    # --------------------------------------
    with left_col:

        st.markdown("""
        <div class="stairs-card">
            <h3 style="margin-top:0; color:#38bdf8 !important;">Every Step Counts</h3>
            <svg viewBox="0 0 520 380" width="100%" xmlns="http://www.w3.org/2000/svg">
                <defs>
                    <linearGradient id="skyGlow" x1="0%" y1="0%" x2="100%" y2="100%">
                        <stop offset="0%" style="stop-color:#facc15; stop-opacity:0.95"/>
                        <stop offset="50%" style="stop-color:#f97316; stop-opacity:0.85"/>
                        <stop offset="100%" style="stop-color:#ec4899; stop-opacity:0.4"/>
                    </linearGradient>
                    <linearGradient id="step1" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" style="stop-color:#3b82f6"/>
                        <stop offset="100%" style="stop-color:#06b6d4"/>
                    </linearGradient>
                    <linearGradient id="step2" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" style="stop-color:#6366f1"/>
                        <stop offset="100%" style="stop-color:#8b5cf6"/>
                    </linearGradient>
                    <linearGradient id="step3" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" style="stop-color:#a855f7"/>
                        <stop offset="100%" style="stop-color:#ec4899"/>
                    </linearGradient>
                    <linearGradient id="step4" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" style="stop-color:#ec4899"/>
                        <stop offset="100%" style="stop-color:#f97316"/>
                    </linearGradient>
                    <linearGradient id="step5" x1="0%" y1="0%" x2="100%" y2="0%">
                        <stop offset="0%" style="stop-color:#f59e0b"/>
                        <stop offset="100%" style="stop-color:#facc15"/>
                    </linearGradient>
                </defs>

                <!-- Glowing Sun of Success -->
                <circle cx="430" cy="82" r="56" fill="url(#skyGlow)" opacity="0.35"/>
                <circle cx="430" cy="82" r="36" fill="url(#skyGlow)"/>

                <!-- Flag at the Summit -->
                <line x1="448" y1="130" x2="448" y2="55" stroke="#f8fafc" stroke-width="4" stroke-linecap="round"/>
                <polygon points="448,58 498,74 448,90" fill="#10b981"/>
                <text x="454" y="79" fill="#ffffff" font-size="11" font-weight="bold" font-family="sans-serif">GOAL</text>

                <!-- Ascending Arrow Path -->
                <path d="M 70 280 Q 220 190 390 105" fill="none" stroke="#38bdf8" stroke-width="2.5" stroke-dasharray="6,6" opacity="0.7"/>

                <!-- Stairs of Success -->
                <rect x="40" y="300" width="90" height="55" rx="6" fill="url(#step1)"/>
                <text x="85" y="332" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold" font-family="sans-serif">PLAN</text>

                <rect x="130" y="255" width="90" height="100" rx="6" fill="url(#step2)"/>
                <text x="175" y="308" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold" font-family="sans-serif">FOCUS</text>

                <rect x="220" y="210" width="90" height="145" rx="6" fill="url(#step3)"/>
                <text x="265" y="285" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold" font-family="sans-serif">ACTION</text>

                <rect x="310" y="165" width="90" height="190" rx="6" fill="url(#step4)"/>
                <text x="355" y="262" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="bold" font-family="sans-serif">GROWTH</text>

                <rect x="400" y="120" width="90" height="235" rx="6" fill="url(#step5)"/>
                <text x="445" y="240" text-anchor="middle" fill="#0f172a" font-size="11" font-weight="bold" font-family="sans-serif">SUCCESS</text>

                <!-- Man Stepping Up on the Stairs -->
                <g transform="translate(218, 128)">
                    <!-- Head -->
                    <circle cx="48" cy="14" r="11" fill="#fde68a"/>
                    <!-- Hair -->
                    <path d="M 38 11 Q 48 -1 59 11 Q 52 7 38 11 Z" fill="#1e293b"/>
                    <!-- Torso (Suit/Jacket leaning forward) -->
                    <path d="M 40 28 L 58 30 L 50 68 L 32 64 Z" fill="#f8fafc"/>
                    <!-- Tie -->
                    <polygon points="49,30 53,30 51,50" fill="#ef4444"/>
                    <!-- Back Arm swinging -->
                    <path d="M 42 33 L 24 52" stroke="#f8fafc" stroke-width="7" stroke-linecap="round"/>
                    <!-- Front Arm reaching up toward success -->
                    <path d="M 55 34 L 78 20" stroke="#f8fafc" stroke-width="7" stroke-linecap="round"/>
                    <circle cx="79" cy="19" r="4" fill="#fde68a"/>
                    <!-- Back Leg pushing off lower step -->
                    <path d="M 35 66 L 14 96 L 0 124" fill="none" stroke="#0f172a" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
                    <!-- Front Leg stepping up onto higher step -->
                    <path d="M 47 67 L 68 58 L 92 80" fill="none" stroke="#0f172a" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>
                    <!-- Shoes -->
                    <ellipse cx="3" cy="127" rx="8" ry="4" fill="#38bdf8"/>
                    <ellipse cx="97" cy="83" rx="9" ry="4.5" fill="#38bdf8"/>
                </g>

                <!-- Sparkles -->
                <circle cx="140" cy="120" r="3" fill="#facc15"/>
                <circle cx="170" cy="85" r="2.5" fill="#38bdf8"/>
                <circle cx="320" cy="60" r="3.5" fill="#f472b6"/>
                <circle cx="370" cy="95" r="2.5" fill="#a78bfa"/>
                <circle cx="95" cy="190" r="2.5" fill="#10b981"/>
            </svg>
            <div class="quote-box">
                "Success is not a giant leap—it is the courage to take the next step every single day."
            </div>
        </div>
        """, unsafe_allow_html=True)

    # --------------------------------------
    # RIGHT: LOGIN & SIGNUP FORMS
    # --------------------------------------
    with right_col:

        st.markdown(
            "<h2>Welcome to RISE UP</h2>",
            unsafe_allow_html=True
        )
        st.write(
            "Build discipline. Track progress. Achieve your goals."
        )

        login_tab, signup_tab = st.tabs([
            "🔐 Login",
            "✨ Create Account"
        ])

        # ----------------------------------
        # LOGIN TAB
        # ----------------------------------
        with login_tab:

            st.subheader("Login to your account")

            with st.form("login_form"):

                email = st.text_input(
                    "Email address"
                )

                password = st.text_input(
                    "Password",
                    type="password"
                )

                login_button = st.form_submit_button(
                    "Login"
                )

                if login_button:

                    if login_user(email, password):

                        st.success("Login successful!")

                        st.rerun()

                    else:

                        st.error(
                            "Incorrect email or password."
                        )

        # ----------------------------------
        # SIGNUP TAB
        # ----------------------------------
        with signup_tab:

            st.subheader("Create your RISE UP account")

            with st.form("signup_form"):

                name = st.text_input(
                    "Your full name"
                )

                email = st.text_input(
                    "Email address",
                    key="signup_email"
                )

                password = st.text_input(
                    "Create password",
                    type="password"
                )

                confirm_password = st.text_input(
                    "Confirm password",
                    type="password"
                )

                signup_button = st.form_submit_button(
                    "Create Account"
                )

                if signup_button:

                    if not name.strip():

                        st.error("Please enter your name.")

                    elif "@" not in email or "." not in email:

                        st.error("Please enter a valid email.")

                    elif len(password) < 8:

                        st.error(
                            "Password must contain at least 8 characters."
                        )

                    elif password != confirm_password:

                        st.error("Passwords do not match.")

                    else:

                        success, message = register_user(
                            name,
                            email,
                            password
                        )

                        if success:

                            st.success(message)

                            st.info(
                                "You can now log in using your account."
                            )

                        else:

                            st.error(message)

    st.stop()


# ==========================================
# AUTHENTICATED USER DASHBOARD
# ==========================================

user_id = st.session_state.user_id
user_name = st.session_state.user_name

today = date.today()
today_string = today.isoformat()


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    st.title("🚀 RISE UP")

    st.markdown(f"""
    <div style="background: linear-gradient(135deg, #6366f1, #ec4899); padding: 14px; border-radius: 12px; margin-bottom: 12px;">
        <div style="font-size: 0.85rem; opacity: 0.9;">Logged in as</div>
        <div style="font-size: 1.2rem; font-weight: 800;">{user_name}</div>
    </div>
    """, unsafe_allow_html=True)

    st.write(f"📅 **Today:** {today.strftime('%d %B %Y')}")

    st.divider()

    st.success("You are logged in.")

    if st.button("🚪 Logout"):

        logout()


# ==========================================
# DATABASE HELPER
# ==========================================

def execute_query(query, params=()):

    conn = get_connection()

    cur = conn.cursor()

    cur.execute(query, params)

    result = cur.fetchall()

    conn.commit()
    conn.close()

    return result


# ==========================================
# DAILY TARGETS
# ==========================================

st.markdown('<span class="section-badge badge-pink">Action Center</span>', unsafe_allow_html=True)
st.header("🎯 Plan Your Targets")

with st.form("target_form", clear_on_submit=True):

    fcol1, fcol2 = st.columns([3, 1])

    with fcol1:
        target = st.text_input(
            "Enter your target",
            placeholder="e.g., Complete 2 hours of Python practice"
        )

    with fcol2:
        points = st.number_input(
            "Assign points",
            min_value=1,
            max_value=100,
            value=10
        )

    add = st.form_submit_button(
        "➕ Add Target"
    )

    if add:

        if target.strip():

            conn = get_connection()
            cur = conn.cursor()

            cur.execute("""
                INSERT INTO targets
                (name, points, done, target_date, user_id)
                VALUES (?, ?, 0, ?, ?)
            """, (
                target.strip(),
                int(points),
                today_string,
                user_id
            ))

            conn.commit()
            conn.close()

            st.success("Target saved successfully!")

            st.rerun()

        else:

            st.warning("Please enter a target.")


# ==========================================
# TODAY'S TARGETS
# ==========================================

st.divider()

st.markdown('<span class="section-badge badge-cyan">Daily Checklist</span>', unsafe_allow_html=True)
st.header("📋 Today's Targets")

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

        total += points

        col1, col2, col3 = st.columns([5, 1, 1])

        with col1:
            done = st.checkbox(
                f"{name} ({points} points)",
                value=bool(saved_done),
                key=f"task_{task_id}"
            )

        if int(done) != saved_done:
            execute_query("""
                UPDATE targets
                SET done = ?
                WHERE id = ? AND user_id = ?
            """, (int(done), task_id, user_id))
            st.rerun()

        with col2:
            with st.popover("✏️ Edit"):
                with st.form(f"edit_{task_id}"):

                    new_name = st.text_input(
                        "Target name",
                        value=name
                    )

                    new_points = st.number_input(
                        "Points",
                        min_value=1,
                        value=int(points)
                    )

                    if st.form_submit_button("Save Changes"):

                        execute_query("""
                            UPDATE targets
                            SET name = ?, points = ?
                            WHERE id = ? AND user_id = ?
                        """, (new_name, new_points, task_id, user_id))

                        st.rerun()

        with col3:
            if st.button("🗑️", key=f"delete_{task_id}"):

                execute_query("""
                    DELETE FROM targets
                    WHERE id = ? AND user_id = ?
                """, (task_id, user_id))

                st.rerun()

        if done:
            earned += points
            completed += 1

else:

    st.info(
        "No targets added today. Start your journey!"
    )


# ==========================================
# DAILY PERFORMANCE
# ==========================================

st.divider()

st.markdown('<span class="section-badge badge-green">Live Scoreboard</span>', unsafe_allow_html=True)
st.header("🏆 Daily Performance")

if total > 0:

    percentage = (earned / total) * 100

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Points", total)

    col2.metric("Earned Points", earned)

    col3.metric(
        "Achievement",
        f"{percentage:.1f}%"
    )

    st.progress(percentage / 100)

    st.write(
        f"Completed Tasks: **{completed}/{len(tasks)}**"
    )

else:

    st.info("Add targets to see your performance.")


# ==========================================
# CALENDAR HISTORY
# ==========================================

st.divider()

st.markdown('<span class="section-badge badge-amber">Time Machine</span>', unsafe_allow_html=True)
st.header("📅 Calendar History")

selected_date = st.date_input(
    "Choose a date",
    value=today
)

selected_date_string = selected_date.isoformat()

calendar_tasks = execute_query("""
    SELECT name, points, done
    FROM targets
    WHERE target_date = ?
    AND user_id = ?
    ORDER BY id
""", (selected_date_string, user_id))

st.subheader(
    f"Targets for {selected_date.strftime('%d %B %Y')}"
)

if calendar_tasks:

    calendar_total = 0
    calendar_earned = 0

    for name, points, done in calendar_tasks:

        status = "✅ Completed" if done else "⏳ Pending"

        st.write(
            f"**{name}** | {points} points | {status}"
        )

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

st.markdown('<span class="section-badge badge-purple">Monthly Analytics</span>', unsafe_allow_html=True)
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
""", (selected_month, user_id))

monthly_data = monthly_data[0]

monthly_count = monthly_data[0] or 0
monthly_total = monthly_data[1] or 0
monthly_earned = monthly_data[2] or 0
monthly_completed = monthly_data[3] or 0

st.subheader(
    monthly_date.strftime("%B %Y")
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Targets", monthly_count)

col2.metric("Total Points", monthly_total)

col3.metric("Earned Points", monthly_earned)

col4.metric("Completed Targets", monthly_completed)

if monthly_total > 0:

    monthly_percentage = (
        monthly_earned / monthly_total
    ) * 100

    st.write(
        f"Monthly Achievement: **{monthly_percentage:.1f}%**"
    )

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
        columns=[
            "Date",
            "Total Targets",
            "Completed Targets"
        ]
    )

    st.bar_chart(
        chart_df.set_index("Date"),
        color=["#8b5cf6", "#10b981"]
    )

else:

    st.info("No chart data available.")


# ==========================================
# YEARLY PERFORMANCE
# ==========================================

st.divider()

st.markdown('<span class="section-badge badge-cyan">Yearly Insights</span>', unsafe_allow_html=True)
st.header("📈 Yearly Performance")

years_data = execute_query("""
    SELECT DISTINCT substr(target_date, 1, 4)
    FROM targets
    WHERE user_id = ?
    AND target_date IS NOT NULL
    ORDER BY 1 DESC
""", (user_id,))

available_years = [
    int(row[0])
    for row in years_data
    if row[0]
]

if today.year not in available_years:

    available_years.insert(0, today.year)

selected_year = st.selectbox(
    "Select year",
    available_years
)

yearly_data = execute_query("""
    SELECT
        COUNT(*),
        SUM(points),
        SUM(CASE WHEN done = 1 THEN points ELSE 0 END),
        SUM(CASE WHEN done = 1 THEN 1 ELSE 0 END)
    FROM targets
    WHERE substr(target_date, 1, 4) = ?
    AND user_id = ?
""", (str(selected_year), user_id))

yearly_data = yearly_data[0]

yearly_count = yearly_data[0] or 0
yearly_total = yearly_data[1] or 0
yearly_earned = yearly_data[2] or 0
yearly_completed = yearly_data[3] or 0

st.subheader(
    f"Performance Report - {selected_year}"
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Targets", yearly_count)

col2.metric("Total Points", yearly_total)

col3.metric("Earned Points", yearly_earned)

col4.metric("Completed Targets", yearly_completed)

if yearly_total > 0:

    yearly_percentage = (
        yearly_earned / yearly_total
    ) * 100

    st.write(
        f"Yearly Achievement: **{yearly_percentage:.1f}%**"
    )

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
        "",
        "Jan", "Feb", "Mar",
        "Apr", "May", "Jun",
        "Jul", "Aug", "Sep",
        "Oct", "Nov", "Dec"
    ]

    yearly_chart = pd.DataFrame(
        [
            {
                "Month": month_names[month],
                "Total Points": total_points or 0,
                "Earned Points": earned_points or 0
            }
            for month, total_points, earned_points
            in yearly_month_data
        ]
    )

    st.bar_chart(
        yearly_chart.set_index("Month"),
        color=["#ec4899", "#06b6d4"]
    )

else:

    st.info("No yearly chart data available.")


# ==========================================
# COMPLETE TARGET HISTORY
# ==========================================

st.divider()

st.markdown('<span class="section-badge badge-pink">Archive</span>', unsafe_allow_html=True)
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
        columns=[
            "Date",
            "Target",
            "Points",
            "Completed"
        ]
    )

    history_df["Completed"] = history_df[
        "Completed"
    ].apply(
        lambda x: "Yes" if x else "No"
    )

    st.dataframe(
        history_df,
        use_container_width=True,
        hide_index=True
    )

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
