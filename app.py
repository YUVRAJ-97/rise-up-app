import streamlit as st
import sqlite3
import pandas as pd
import hashlib
import hmac
import secrets
from datetime import date, datetime, timedelta
from pathlib import Path
import calendar

# =========================================================
# RISE UP 2.0 — Premium productivity and goal tracker
# Keeps the existing SQLite users/targets tables and data.
# =========================================================

st.set_page_config(
    page_title="RISE UP | Plan Tonight. Conquer Tomorrow.",
    page_icon="🚀",
    layout="wide",
    initial_sidebar_state="expanded",
)

DB_PATH = Path(__file__).resolve().parent / "rise_up.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_database():
    """Create missing tables/columns without dropping existing data."""
    with get_connection() as conn:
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
        columns = {
            row["name"] for row in cur.execute("PRAGMA table_info(targets)").fetchall()
        }
        if "target_date" not in columns:
            cur.execute("ALTER TABLE targets ADD COLUMN target_date TEXT")
        if "user_id" not in columns:
            cur.execute("ALTER TABLE targets ADD COLUMN user_id INTEGER")
        cur.execute(
            "UPDATE targets SET target_date = ? WHERE target_date IS NULL OR target_date = ''",
            (date.today().isoformat(),),
        )

        # Preserve legacy targets that pre-date user accounts by assigning them
        # to the first-created account, but only when an account exists.
        first_user = cur.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if first_user:
            cur.execute(
                "UPDATE targets SET user_id = ? WHERE user_id IS NULL",
                (first_user["id"],),
            )


init_database()


# ------------------------- Security -------------------------

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 200_000
    )
    return salt.hex(), digest.hex()


def verify_password(password, salt_hex, saved_hash):
    _, candidate = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, saved_hash)


def register_user(name, email, password):
    salt, password_hash = hash_password(password)
    try:
        with get_connection() as conn:
            conn.execute(
                """INSERT INTO users
                   (full_name, email, password_salt, password_hash, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    name.strip(),
                    email.strip().lower(),
                    salt,
                    password_hash,
                    date.today().isoformat(),
                ),
            )
            new_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            # If this is the first account, attach any old unassigned targets.
            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if user_count == 1:
                conn.execute(
                    "UPDATE targets SET user_id = ? WHERE user_id IS NULL",
                    (new_id,),
                )
        return True, "Your RISE UP account has been created."
    except sqlite3.IntegrityError:
        return False, "This email is already registered."


def login_user(email, password):
    with get_connection() as conn:
        user = conn.execute(
            """SELECT id, full_name, password_salt, password_hash
               FROM users WHERE email = ?""",
            (email.strip().lower(),),
        ).fetchone()
    if user and verify_password(password, user["password_salt"], user["password_hash"]):
        st.session_state.user_id = user["id"]
        st.session_state.user_name = user["full_name"]
        return True
    return False


def logout():
    st.session_state.user_id = None
    st.session_state.user_name = None
    st.rerun()


# ------------------------- Styling -------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');

:root {
  --bg: #07111f;
  --panel: #101e33;
  --panel2: #142641;
  --text: #edf4ff;
  --muted: #a8b8d0;
  --cyan: #38bdf8;
  --gold: #fbbf24;
}
html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
.stApp {
  background:
    radial-gradient(ellipse at 12% 0%, rgba(56,189,248,.15), transparent 34%),
    radial-gradient(ellipse at 90% 10%, rgba(139,92,246,.14), transparent 32%),
    linear-gradient(145deg, #07111f 0%, #0a1729 55%, #10172d 100%);
  color: var(--text);
}
[data-testid="stHeader"] { background: rgba(7,17,31,.72); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0b1930 0%, #101b32 100%);
  border-right: 1px solid rgba(148,163,184,.16);
}
[data-testid="stSidebar"] * { color: #edf4ff; }
h1, h2, h3 { font-family: 'Space Grotesk', sans-serif !important; color: #f8fbff !important; }
p, label, .stMarkdown, [data-testid="stMetricLabel"] { color: #dce8f8; }
div[data-testid="stMetric"] {
  background: linear-gradient(145deg, rgba(23,42,68,.96), rgba(14,29,50,.96));
  border: 1px solid rgba(148,163,184,.19);
  padding: 17px 19px;
  border-radius: 18px;
  box-shadow: 0 10px 28px rgba(0,0,0,.18);
}
[data-testid="stMetricValue"] { color: #ffffff; }
[data-testid="stMetricLabel"] { color: #b9cbe3; }
.stTextInput input, .stNumberInput input, .stTextArea textarea {
  background: #f8fbff !important; color: #111827 !important;
  -webkit-text-fill-color: #111827 !important; border-radius: 10px !important;
}
.stTextInput input::placeholder, .stTextArea textarea::placeholder { color: #64748b !important; }
div[data-baseweb="select"] > div { background: #f8fbff !important; color: #111827 !important; }
.stButton > button, .stFormSubmitButton > button {
  border: 0; border-radius: 11px; font-weight: 700;
  background: linear-gradient(100deg, #2563eb, #7c3aed);
  color: white; padding: .55rem 1rem;
}
.stButton > button:hover, .stFormSubmitButton > button:hover {
  border: 0; color: white; filter: brightness(1.12);
  box-shadow: 0 5px 20px rgba(59,130,246,.28);
}
hr { border-color: rgba(148,163,184,.22); }
div[data-testid="stProgressBar"] > div > div { background: linear-gradient(90deg,#22c55e,#38bdf8,#a78bfa); }
.ru-hero {
  position: relative; overflow: hidden; border-radius: 25px; padding: 30px 28px;
  background: linear-gradient(115deg, rgba(20,42,76,.98), rgba(46,35,91,.96) 58%, rgba(121,65,44,.92));
  border: 1px solid rgba(255,255,255,.16); box-shadow: 0 18px 55px rgba(0,0,0,.28);
}
.ru-hero h1 { font-size: clamp(2.1rem, 5vw, 3.8rem); margin: 0; letter-spacing: .04em; }
.ru-hero p { color: #e0eaff; font-size: 1.05rem; margin-bottom: 0; }
.ru-kicker { color: #fcd34d; font-size: .78rem; font-weight: 800; letter-spacing: .2em; }
.ru-card {
  border-radius: 18px; padding: 18px 20px; min-height: 115px; color: white;
  border: 1px solid rgba(255,255,255,.15); box-shadow: 0 10px 25px rgba(0,0,0,.18);
}
.ru-card h3 { font-size: 1rem; margin: 0 0 8px 0; color: white !important; }
.ru-card .big { font-size: 1.8rem; font-weight: 800; color: white; }
.ru-card .small { color: rgba(255,255,255,.82); font-size: .83rem; }
.ru-blue { background: linear-gradient(135deg,#1d4ed8,#2563eb); }
.ru-green { background: linear-gradient(135deg,#047857,#16a34a); }
.ru-purple { background: linear-gradient(135deg,#6d28d9,#9333ea); }
.ru-orange { background: linear-gradient(135deg,#c2410c,#f97316); }
.ru-teal { background: linear-gradient(135deg,#0f766e,#0d9488); }
.ru-pink { background: linear-gradient(135deg,#be185d,#db2777); }
.ru-gold { background: linear-gradient(135deg,#a16207,#eab308); }
.ru-login {
  border-radius: 25px; padding: 26px; background: rgba(13,27,48,.92);
  border: 1px solid rgba(148,163,184,.22); box-shadow: 0 20px 60px rgba(0,0,0,.32);
}
.ru-stairs {
  min-height: 340px; height: 100%; position: relative; overflow: hidden;
  border-radius: 25px; padding: 24px;
  background: radial-gradient(circle at 78% 14%, rgba(253,224,71,.65), transparent 22%),
              linear-gradient(160deg,#172554 0%,#312e81 48%,#7c2d12 100%);
  border: 1px solid rgba(255,255,255,.2);
}
.ru-stairs:before {
  content: "✦       ·       ✧          ✦";
  position: absolute; top: 20px; right: 18px; color: #fff4bd; font-size: 22px;
}
.stair-art { position:absolute; bottom:22px; left:18px; width:92%; height:205px; }
.stair { position:absolute; height:25px; transform:skewY(-25deg); border:1px solid rgba(255,255,255,.35);
  background:linear-gradient(90deg,#f59e0b,#fde68a); box-shadow:0 7px 18px rgba(0,0,0,.22); }
.stair.s1 { width:42%; bottom:0; left:0; }
.stair.s2 { width:37%; bottom:37px; left:12%; }
.stair.s3 { width:32%; bottom:74px; left:24%; }
.stair.s4 { width:27%; bottom:111px; left:36%; }
.stair.s5 { width:22%; bottom:148px; left:48%; }
.climber { position:absolute; bottom:154px; left:58%; font-size:46px; filter:drop-shadow(0 5px 5px rgba(0,0,0,.35)); }
.ru-login-title { color:#fff; font-family:'Space Grotesk',sans-serif; font-size:1.6rem; font-weight:700; }
.ru-muted { color:#b9cbe3; }
.ru-section { padding: 8px 0 2px 0; }
</style>
""", unsafe_allow_html=True)


def hero():
    st.markdown("""
    <div class="ru-hero">
      <div class="ru-kicker">YOUR JOURNEY STARTS TODAY</div>
      <h1>🚀 RISE UP</h1>
      <p>PLAN TONIGHT. CONQUER TOMORROW.</p>
    </div>
    """, unsafe_allow_html=True)


def metric_card(title, value, note, color):
    st.markdown(
        f'<div class="ru-card {color}"><h3>{title}</h3>'
        f'<div class="big">{value}</div><div class="small">{note}</div></div>',
        unsafe_allow_html=True,
    )


# ------------------------- Session -------------------------

if "user_id" not in st.session_state:
    st.session_state.user_id = None
if "user_name" not in st.session_state:
    st.session_state.user_name = None


# ------------------------- Login / Registration -------------------------

if st.session_state.user_id is None:
    hero()
    st.write("")
    left, right = st.columns([1.08, 0.92], gap="large")

    with left:
        st.markdown("""
        <div class="ru-stairs">
          <div class="ru-kicker">SMALL STEPS. BIG DESTINATIONS.</div>
          <div style="font-size:1.65rem;font-weight:800;color:white;max-width:360px;line-height:1.2;margin-top:14px">
            EVERY STEP TAKES YOU CLOSER TO SUCCESS.
          </div>
          <div style="color:#fef3c7;margin-top:10px">Build discipline. Keep climbing. Become your best.</div>
          <div class="stair-art">
            <div class="stair s1"></div><div class="stair s2"></div>
            <div class="stair s3"></div><div class="stair s4"></div>
            <div class="stair s5"></div><div class="climber">🧗</div>
          </div>
        </div>
        """, unsafe_allow_html=True)

    with right:
        st.markdown('<div class="ru-login">', unsafe_allow_html=True)
        st.markdown('<div class="ru-login-title">Welcome to your next level</div>', unsafe_allow_html=True)
        st.markdown('<div class="ru-muted">Sign in or create an account to continue your success journey.</div>', unsafe_allow_html=True)
        login_tab, signup_tab = st.tabs(["🔐 Login", "✨ Create Account"])

        with login_tab:
            with st.form("login_form"):
                email = st.text_input("Email address", key="login_email")
                password = st.text_input("Password", type="password", key="login_password")
                submitted = st.form_submit_button("Login to RISE UP", use_container_width=True)
                if submitted:
                    if login_user(email, password):
                        st.success("Login successful. Welcome back!")
                        st.rerun()
                    else:
                        st.error("Incorrect email or password.")

        with signup_tab:
            with st.form("signup_form"):
                name = st.text_input("Your full name", key="signup_name")
                email_new = st.text_input("Email address", key="signup_email")
                password_new = st.text_input("Create password (minimum 8 characters)", type="password", key="signup_password")
                confirm = st.text_input("Confirm password", type="password", key="signup_confirm")
                created = st.form_submit_button("Create my account", use_container_width=True)
                if created:
                    if not name.strip():
                        st.error("Please enter your name.")
                    elif "@" not in email_new or "." not in email_new.split("@")[-1]:
                        st.error("Please enter a valid email address.")
                    elif len(password_new) < 8:
                        st.error("Password must contain at least 8 characters.")
                    elif password_new != confirm:
                        st.error("Passwords do not match.")
                    else:
                        ok, message = register_user(name, email_new, password_new)
                        if ok:
                            st.success(message + " You can now log in.")
                        else:
                            st.error(message)
        st.markdown('</div>', unsafe_allow_html=True)

    st.stop()


# ------------------------- User / query helpers -------------------------

user_id = st.session_state.user_id
user_name = st.session_state.user_name
today = date.today()
today_s = today.isoformat()


def query(sql, params=()):
    with get_connection() as conn:
        return conn.execute(sql, params).fetchall()


def execute(sql, params=()):
    with get_connection() as conn:
        conn.execute(sql, params)


# ------------------------- Sidebar navigation -------------------------

NAV_PAGES = [
    "🏠 Overview", "🎯 Daily Targets", "📅 Calendar History",
    "📊 Monthly Report", "📈 Yearly Report", "📚 Complete History",
]

# Apply requests from Overview quick-action buttons BEFORE creating the widget.
# Streamlit widget state must be set before the widget is instantiated in a run.
if "ru_navigation" not in st.session_state:
    st.session_state["ru_navigation"] = "🏠 Overview"
_pending_page = st.session_state.pop("nav_override", None)
if _pending_page in NAV_PAGES:
    st.session_state["ru_navigation"] = _pending_page

with st.sidebar:
    st.markdown("## 🚀 RISE UP")
    st.caption("PLAN TONIGHT. CONQUER TOMORROW.")
    st.write(f"Welcome, **{user_name}**")
    st.divider()
    page = st.radio(
        "NAVIGATION",
        NAV_PAGES,
        key="ru_navigation",
        label_visibility="visible",
    )
    st.divider()
    st.caption("Every small step counts.")
    if st.button("🚪 Logout", use_container_width=True):
        logout()


# ------------------------- Load data -------------------------

all_rows = query(
    """SELECT id, name, points, done, target_date
       FROM targets WHERE user_id = ? ORDER BY target_date DESC, id DESC""",
    (user_id,),
)
all_df = pd.DataFrame([dict(r) for r in all_rows]) if all_rows else pd.DataFrame(
    columns=["id", "name", "points", "done", "target_date"]
)
if not all_df.empty:
    all_df["points"] = pd.to_numeric(all_df["points"], errors="coerce").fillna(0)
    all_df["done"] = pd.to_numeric(all_df["done"], errors="coerce").fillna(0).astype(int)

today_df = all_df[all_df["target_date"] == today_s].copy() if not all_df.empty else all_df.copy()
today_total = int(today_df["points"].sum()) if not today_df.empty else 0
today_earned = int(today_df.loc[today_df["done"] == 1, "points"].sum()) if not today_df.empty else 0
today_done = int((today_df["done"] == 1).sum()) if not today_df.empty else 0
today_count = len(today_df)
today_pct = round(today_earned / today_total * 100) if today_total else 0

all_total = int(all_df["points"].sum()) if not all_df.empty else 0
all_earned = int(all_df.loc[all_df["done"] == 1, "points"].sum()) if not all_df.empty else 0
all_completed = int((all_df["done"] == 1).sum()) if not all_df.empty else 0
all_count = len(all_df)
all_pct = round(all_earned / all_total * 100) if all_total else 0

# ------------------------- Overview -------------------------

if page == "🏠 Overview":
    hero()
    st.markdown(f"### Good { 'morning' if datetime.now().hour < 12 else 'afternoon' if datetime.now().hour < 18 else 'evening'}, {user_name.split()[0]} 👋")
    st.markdown("Your success is built one intentional action at a time.")

    cards = st.columns(4)
    with cards[0]:
        metric_card("TODAY'S TARGETS", today_count, f"{today_done} completed", "ru-blue")
    with cards[1]:
        metric_card("POINTS EARNED", today_earned, f"Out of {today_total} today", "ru-green")
    with cards[2]:
        metric_card("TODAY'S PROGRESS", f"{today_pct}%", "Daily achievement", "ru-purple")
    with cards[3]:
        metric_card("ALL-TIME POINTS", all_earned, f"{all_completed} targets completed", "ru-orange")

    st.write("")
    st.subheader("🌟 Today's progress")
    st.progress(today_pct / 100 if today_total else 0)
    st.caption(f"{today_done} of {today_count} targets completed · {today_earned} of {today_total} points earned")

    st.subheader("🪜 Your success staircase")
    st.caption("Every completed target takes you one step further. Keep showing up.")
    levels = [
        ("Step 1", "START", 0),
        ("Step 2", "BUILD", 5),
        ("Step 3", "DISCIPLINE", 15),
        ("Step 4", "MOMENTUM", 30),
        ("Step 5", "ACHIEVER", 50),
        ("Summit", "RISE UP", 100),
    ]
    level = sum(1 for _, _, threshold in levels if all_completed >= threshold) - 1
    level = max(0, min(level, len(levels) - 1))
    stair_cols = st.columns(6)
    for i, (step, label, threshold) in enumerate(levels):
        with stair_cols[i]:
            active = i <= level
            bg = "#b7791f" if active else "#26364d"
            fg = "#fff" if active else "#a9b8cc"
            st.markdown(
                f'<div style="margin-top:{(5-i)*13}px;background:{bg};padding:12px 5px;'
                f'border-radius:10px;text-align:center;color:{fg};min-height:82px;'
                f'border:1px solid rgba(255,255,255,.15)">'
                f'<div style="font-size:1.15rem">{"🏆" if i == level else "⬆️" if active else "🔒"}</div>'
                f'<b>{step}</b><br><small>{label}</small></div>',
                unsafe_allow_html=True,
            )
    st.info(f"Current milestone: **{levels[level][1]}** · {all_completed} completed targets in total.")

    st.subheader("⚡ Quick actions")
    quick1, quick2 = st.columns(2)
    with quick1:
        st.write("Ready to set today's priorities?")
        if st.button("🎯 Go to Daily Targets", use_container_width=True):
            st.session_state["ru_navigation"] = "🎯 Daily Targets"
            st.rerun()
    with quick2:
        st.write("Review how far you have come.")
        if st.button("📚 View Complete History", use_container_width=True):
            st.session_state["ru_navigation"] = "📚 Complete History"
            st.rerun()


# ------------------------- Daily targets -------------------------

elif page == "🎯 Daily Targets":
    st.title("🎯 Daily Targets")
    st.caption(f"Plan your day · {today.strftime('%A, %d %B %Y')}")
    with st.form("add_target_form", clear_on_submit=True):
        c1, c2 = st.columns([3, 1])
        with c1:
            target_name = st.text_input("What do you want to accomplish?")
        with c2:
            points = st.number_input("Points", min_value=1, max_value=1000, value=10, step=1)
        target_date = st.date_input("Target date", value=today)
        add = st.form_submit_button("➕ Add target", use_container_width=True)
        if add:
            if target_name.strip():
                execute(
                    """INSERT INTO targets (name, points, done, target_date, user_id)
                       VALUES (?, ?, 0, ?, ?)""",
                    (target_name.strip(), int(points), target_date.isoformat(), user_id),
                )
                st.success("Target saved.")
                st.rerun()
            else:
                st.warning("Please enter a target name.")

    st.divider()
    st.subheader("Today's checklist")
    rows = query(
        """SELECT id, name, points, done FROM targets
           WHERE user_id = ? AND target_date = ? ORDER BY id""",
        (user_id, today_s),
    )
    if not rows:
        st.info("No targets added for today yet. Add your first target above.")
    for row in rows:
        a, b, c = st.columns([5, 1, 1])
        with a:
            checked = st.checkbox(
                f"{row['name']}  ·  {row['points']} points",
                value=bool(row["done"]),
                key=f"done_{row['id']}",
            )
            if int(checked) != int(row["done"]):
                execute(
                    "UPDATE targets SET done = ? WHERE id = ? AND user_id = ?",
                    (int(checked), row["id"], user_id),
                )
                st.rerun()
        with b:
            with st.popover("✏️ Edit"):
                with st.form(f"edit_target_{row['id']}"):
                    new_name = st.text_input("Target name", value=row["name"])
                    new_points = st.number_input("Points", min_value=1, max_value=1000, value=int(row["points"]))
                    if st.form_submit_button("Save changes"):
                        if new_name.strip():
                            execute(
                                "UPDATE targets SET name = ?, points = ? WHERE id = ? AND user_id = ?",
                                (new_name.strip(), int(new_points), row["id"], user_id),
                            )
                            st.success("Target updated.")
                            st.rerun()
                        else:
                            st.error("Target name cannot be empty.")
        with c:
            if st.button("🗑️", key=f"delete_target_{row['id']}", help="Delete this target"):
                execute("DELETE FROM targets WHERE id = ? AND user_id = ?", (row["id"], user_id))
                st.rerun()

    st.divider()
    st.subheader("Today's performance")
    m1, m2, m3 = st.columns(3)
    m1.metric("Total points", today_total)
    m2.metric("Earned points", today_earned)
    m3.metric("Achievement", f"{today_pct}%")
    st.progress(today_pct / 100 if today_total else 0)


# ------------------------- Calendar history -------------------------

elif page == "📅 Calendar History":
    st.title("📅 Calendar History")
    selected_date = st.date_input("Choose a date", value=today, key="history_date")
    selected_s = selected_date.isoformat()
    rows = query(
        """SELECT name, points, done FROM targets
           WHERE user_id = ? AND target_date = ? ORDER BY id""",
        (user_id, selected_s),
    )
    st.subheader(selected_date.strftime("%A, %d %B %Y"))
    if rows:
        total = sum(int(r["points"]) for r in rows)
        earned = sum(int(r["points"]) for r in rows if r["done"])
        for r in rows:
            st.write(f"{'✅' if r['done'] else '⏳'} **{r['name']}** · {r['points']} points")
        x, y, z = st.columns(3)
        x.metric("Targets", len(rows))
        y.metric("Total points", total)
        z.metric("Earned points", earned)
        st.progress(earned / total if total else 0)
    else:
        st.info("No targets found for this date.")


# ------------------------- Monthly report -------------------------

elif page == "📊 Monthly Report":
    st.title("📊 Monthly Performance")
    chosen_month = st.date_input("Select any date in the month", value=today.replace(day=1), key="month_pick")
    month_key = chosen_month.strftime("%Y-%m")
    rows = query(
        """SELECT target_date, name, points, done FROM targets
           WHERE user_id = ? AND substr(target_date, 1, 7) = ?
           ORDER BY target_date""",
        (user_id, month_key),
    )
    df = pd.DataFrame([dict(r) for r in rows]) if rows else pd.DataFrame()
    count = len(df)
    total = int(df["points"].sum()) if count else 0
    earned = int(df.loc[df["done"] == 1, "points"].sum()) if count else 0
    completed = int((df["done"] == 1).sum()) if count else 0
    pct = round(earned / total * 100) if total else 0
    st.subheader(chosen_month.strftime("%B %Y"))
    a, b, c, d = st.columns(4)
    a.metric("Total targets", count)
    b.metric("Total points", total)
    c.metric("Earned points", earned)
    d.metric("Completed targets", completed)
    st.progress(pct / 100 if total else 0)
    st.caption(f"Monthly achievement: {pct}%")
    if count:
        daily = df.groupby("target_date", as_index=False).agg(
            **{"Total points": ("points", "sum"),
               "Earned points": ("points", lambda s: int(s[df.loc[s.index, "done"].eq(1)].sum()))}
        )
        daily["Date"] = pd.to_datetime(daily["target_date"]).dt.strftime("%d %b")
        st.subheader("Daily points")
        st.bar_chart(daily.set_index("Date")[["Total points", "Earned points"]])
    else:
        st.info("No records for this month yet.")


# ------------------------- Yearly report -------------------------

elif page == "📈 Yearly Report":
    st.title("📈 Yearly Performance")
    year_rows = query(
        """SELECT DISTINCT substr(target_date, 1, 4) AS yr FROM targets
           WHERE user_id = ? AND target_date IS NOT NULL ORDER BY yr DESC""",
        (user_id,),
    )
    years = [int(r["yr"]) for r in year_rows if r["yr"]]
    if today.year not in years:
        years.insert(0, today.year)
    selected_year = st.selectbox("Select year", years)
    rows = query(
        """SELECT target_date, name, points, done FROM targets
           WHERE user_id = ? AND substr(target_date, 1, 4) = ? ORDER BY target_date""",
        (user_id, str(selected_year)),
    )
    df = pd.DataFrame([dict(r) for r in rows]) if rows else pd.DataFrame()
    count = len(df)
    total = int(df["points"].sum()) if count else 0
    earned = int(df.loc[df["done"] == 1, "points"].sum()) if count else 0
    completed = int((df["done"] == 1).sum()) if count else 0
    pct = round(earned / total * 100) if total else 0
    a, b, c, d = st.columns(4)
    a.metric("Total targets", count)
    b.metric("Total points", total)
    c.metric("Earned points", earned)
    d.metric("Completed targets", completed)
    st.progress(pct / 100 if total else 0)
    st.caption(f"Yearly achievement: {pct}%")
    if count:
        df["month"] = pd.to_datetime(df["target_date"]).dt.month
        monthly = df.groupby("month").apply(
            lambda g: pd.Series({
                "Total points": g["points"].sum(),
                "Earned points": g.loc[g["done"] == 1, "points"].sum(),
            })
        ).reset_index()
        monthly["Month"] = monthly["month"].apply(lambda m: calendar.month_abbr[int(m)])
        st.subheader("Month-wise performance")
        st.bar_chart(monthly.set_index("Month")[["Total points", "Earned points"]])
    else:
        st.info("No records for this year yet.")


# ------------------------- Complete history -------------------------

elif page == "📚 Complete History":
    st.title("📚 Complete Target History")
    if all_df.empty:
        st.info("Your completed and pending targets will appear here.")
    else:
        filt1, filt2 = st.columns(2)
        with filt1:
            status = st.selectbox("Status", ["All", "Completed", "Pending"])
        with filt2:
            date_filter = st.selectbox("Date range", ["All time", "Last 7 days", "Last 30 days", "This year"])
        history = all_df.copy()
        if status == "Completed":
            history = history[history["done"] == 1]
        elif status == "Pending":
            history = history[history["done"] == 0]
        if date_filter != "All time":
            history["date_obj"] = pd.to_datetime(history["target_date"], errors="coerce")
            if date_filter == "Last 7 days":
                history = history[history["date_obj"] >= pd.Timestamp(today - timedelta(days=6))]
            elif date_filter == "Last 30 days":
                history = history[history["date_obj"] >= pd.Timestamp(today - timedelta(days=29))]
            else:
                history = history[history["date_obj"].dt.year == today.year]
        st.metric("Records shown", len(history))
        if not history.empty:
            display = history[["target_date", "name", "points", "done"]].copy()
            display["Status"] = display["done"].map({1: "✅ Completed", 0: "⏳ Pending"})
            display = display.rename(columns={"target_date": "Date", "name": "Target", "points": "Points"})
            st.dataframe(display[["Date", "Target", "Points", "Status"]], use_container_width=True, hide_index=True)
            csv = display[["Date", "Target", "Points", "Status"]].to_csv(index=False).encode("utf-8")
            st.download_button("⬇️ Download history as CSV", csv, "rise_up_history.csv", "text/csv")
        else:
            st.info("No records match those filters.")

st.markdown("""
<div style="text-align:center;padding:28px 0 10px;color:#8295b2;font-size:.82rem">
  🚀 RISE UP · PLAN TONIGHT. CONQUER TOMORROW. · Keep climbing, one step at a time.
</div>
""", unsafe_allow_html=True)
