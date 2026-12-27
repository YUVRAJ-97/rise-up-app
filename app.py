import streamlit as st
import streamlit.components.v1 as components
import sqlite3
import pandas as pd
import hashlib
import hmac
import secrets
import os
import shutil
import tempfile

from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo


def get_app_today():
    try:
        return datetime.now(ZoneInfo("Asia/Kolkata")).date()
    except Exception:
        return date.today()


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

DB_PATH = Path(
    os.environ.get("RISE_UP_DB_PATH")
    or (Path(__file__).resolve().parent / "rise_up.db")
)


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def claim_unclaimed_targets(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "UPDATE targets SET user_id = ? WHERE user_id IS NULL",
        (user_id,),
    )
    conn.commit()
    conn.close()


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
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            active INTEGER DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    session_cols = [
        row[1]
        for row in cur.execute("PRAGMA table_info(auth_sessions)").fetchall()
    ]
    if "active" not in session_cols:
        cur.execute("ALTER TABLE auth_sessions ADD COLUMN active INTEGER DEFAULT 1")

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
    """, (get_app_today().isoformat(),))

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
# PERSISTENT LOGIN SYSTEM (ONE-TIME LOGIN)
# ==========================================

COOKIE_NAME = "rise_up_auth_token"
STORAGE_KEY = "rise_up_session_token"


def _set_device_auth_storage(token):
    """Writes token to browser cookie + localStorage + URL query param."""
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
    """On refresh/reopen, if ?session= is missing, pull from localStorage and reload once with ?session=."""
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
    """, (token, user_id, get_app_today().isoformat()))
    conn.commit()
    conn.close()

    st.session_state.session_token = token
    st.session_state["_ls_restore_attempted"] = False
    st.query_params["session"] = token
    _set_device_auth_storage(token)
    return token


def restore_persistent_session():
    # 1. Check URL query param first (survives refresh when attached)
    token = st.query_params.get("session")

    # 2. Check native Streamlit cookies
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

if "user_id" not in st.session_state:
    st.session_state.user_id = None

if "user_name" not in st.session_state:
    st.session_state.user_name = None

if "session_token" not in st.session_state:
    st.session_state.session_token = None

if st.session_state.user_id is None:
    restored = restore_persistent_session()
    if restored:
        st.session_state.user_id, st.session_state.user_name = restored


# ==========================================
# PROFESSIONAL THEME
# ==========================================

st.markdown("""
<style>

/* FIX INPUT BOX VISIBILITY */

.stTextInput input {
    background-color: #ffffff !important;
    color: #000000 !important;
    -webkit-text-fill-color: #000000 !important;
}

.stNumberInput input {
    background-color: #ffffff !important;
    color: #000000 !important;
    -webkit-text-fill-color: #000000 !important;
}

.stTextArea textarea {
    background-color: #ffffff !important;
    color: #000000 !important;
    -webkit-text-fill-color: #000000 !important;
}

.stSelectbox div[data-baseweb="select"] {
    background-color: #ffffff !important;
    color: #000000 !important;
}

.stTextInput input::placeholder,
.stNumberInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #666666 !important;
    opacity: 1 !important;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# HEADER
# ==========================================

st.markdown(
    """
    <h1 style="text-align:center;">
        🚀 RISE UP
    </h1>
    <h4 style="text-align:center; color:#38bdf8;">
        PLAN TONIGHT. CONQUER TOMORROW.
    </h4>
    <hr>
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
            get_app_today().isoformat()
        ))

        user_id = cur.lastrowid

        # Assign old unclaimed targets to the first account.
        # Existing targets remain in the database.

        cur.execute("""
            SELECT COUNT(*) FROM users
        """)

        conn.commit()
        conn.close()

        claim_unclaimed_targets(user_id)

        return True, "Account created successfully!", user_id

    except sqlite3.IntegrityError:

        conn.close()

        return False, "This email is already registered.", None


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

            claim_unclaimed_targets(user_id)
            st.session_state.user_id = user_id
            st.session_state.user_name = name
            create_persistent_session(user_id)

            return True

    return False


# ==========================================
# LOGOUT
# ==========================================

def logout():

    revoke_persistent_session()
    st.session_state.user_id = None
    st.session_state.user_name = None

    st.rerun()


# ==========================================
# LOGIN / SIGNUP SCREEN
# ==========================================

if st.session_state.user_id is None:

    _inject_localstorage_restore_script()

    st.markdown(
        "<h2 style='text-align:center;'>Welcome to RISE UP</h2>",
        unsafe_allow_html=True
    )

    st.write(
        "Build discipline. Track progress. Achieve your goals."
    )

    login_tab, signup_tab = st.tabs([
        "🔐 Login",
        "✨ Create Account"
    ])

    # --------------------------------------
    # LOGIN TAB
    # --------------------------------------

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

    # --------------------------------------
    # SIGNUP TAB
    # --------------------------------------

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

                    success, message, new_user_id = register_user(
                        name,
                        email,
                        password
                    )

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
# AUTHENTICATED USER DASHBOARD
# ==========================================

user_id = st.session_state.user_id
user_name = st.session_state.user_name

today = get_app_today()
today_string = today.isoformat()
tomorrow = today + timedelta(days=1)
tomorrow_string = tomorrow.isoformat()


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    st.title("🚀 RISE UP")

    st.write(
        f"Welcome, **{user_name}**!"
    )

    st.divider()

    st.success("Stay-logged-in active.")

    if st.button("🚪 Logout"):

        logout()

    with st.expander("💾 Backup & Restore"):
        if DB_PATH.exists():
            with open(DB_PATH, "rb") as f:
                st.download_button(
                    "Download DB Backup",
                    data=f.read(),
                    file_name="rise_up_backup.db",
                    mime="application/octet-stream",
                )
        uploaded_db = st.file_uploader("Restore DB Backup", type=["db"])
        if uploaded_db is not None and st.button("Apply Backup"):
            DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(delete=False, dir=DB_PATH.parent) as tmp:
                tmp.write(uploaded_db.getvalue())
                tmp_path = Path(tmp.name)
            shutil.replace(tmp_path, DB_PATH)
            init_database()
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
# DAILY TARGETS (PLAN FOR TOMORROW / TODAY)
# ==========================================

st.header("🎯 Plan Your Targets")

plan_for_option = st.radio(
    "Plan target for",
    options=["Tomorrow", "Today", "Custom Date"],
    index=0,
    horizontal=True
)

if plan_for_option == "Tomorrow":
    planned_date = tomorrow
elif plan_for_option == "Today":
    planned_date = today
else:
    planned_date = st.date_input(
        "Select target date",
        value=tomorrow,
        key="planned_custom_date"
    )

planned_date_string = planned_date.isoformat()

with st.form("target_form", clear_on_submit=True):

    target = st.text_input(
        f"Enter your target for {planned_date.strftime('%d %b %Y')}"
    )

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
                planned_date_string,
                user_id
            ))

            conn.commit()
            conn.close()

            st.success(
                f"Target saved for {planned_date.strftime('%d %b %Y')}!"
            )

            st.rerun()

        else:

            st.warning("Please enter a target.")


# ==========================================
# TODAY'S TARGETS (SET YESTERDAY FOR TODAY)
# ==========================================

st.divider()

st.header("📋 Today's Targets")
st.caption("Check off targets you planned yesterday for today, while planning tomorrow's targets above.")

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
# TOMORROW'S QUEUED TARGETS PREVIEW
# ==========================================

tomorrow_tasks = execute_query("""
    SELECT name, points
    FROM targets
    WHERE target_date = ?
    AND user_id = ?
    ORDER BY id
""", (tomorrow_string, user_id))

if tomorrow_tasks:
    with st.expander(f"🌙 Queued for Tomorrow ({tomorrow.strftime('%d %b %Y')}) — {len(tomorrow_tasks)} targets"):
        for t_name, t_points in tomorrow_tasks:
            st.write(f"• **{t_name}** ({t_points} points)")


# ==========================================
# DAILY PERFORMANCE
# ==========================================

st.divider()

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

    st.progress(min(max(percentage / 100, 0.0), 1.0))

    st.write(
        f"Completed Tasks: {completed}/{len(tasks)}"
    )

else:

    st.info("Add targets to see your performance.")


# ==========================================
# CALENDAR HISTORY
# ==========================================

st.divider()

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
        f"Monthly Achievement: {monthly_percentage:.1f}%"
    )

    st.progress(min(max(monthly_percentage / 100, 0.0), 1.0))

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
        chart_df.set_index("Date")
    )

else:

    st.info("No chart data available.")


# ==========================================
# YEARLY PERFORMANCE
# ==========================================

st.divider()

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
        f"Yearly Achievement: {yearly_percentage:.1f}%"
    )

    st.progress(min(max(yearly_percentage / 100, 0.0), 1.0))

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
        yearly_chart.set_index("Month")
    )

else:

    st.info("No yearly chart data available.")


# ==========================================
# COMPLETE TARGET HISTORY
# ==========================================

st.divider()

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
<div style="text-align:center; padding:20px;">

<h3>Believe in Yourself. RISE UP! 🚀</h3>

<p style="color:#38bdf8;">
Your goals. Your discipline. Your success.
</p>

</div>
""", unsafe_allow_html=True)
