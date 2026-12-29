import streamlit as st
import sqlite3
import base64
import os
import secrets
import string
import math
import pandas as pd
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken

st.set_page_config(page_title="Zero-Knowledge Password Vault", page_icon="🔐", layout="wide")

# --- CUSTOM INTERCHANGING BACKGROUND GALLERY ---
def encode_image(image_file: str):
    if os.path.exists(image_file):
        with open(image_file, "rb") as f:
            return base64.b64encode(f.read()).decode()
    return None

def set_interchanging_backgrounds(img1_path: str, img2_path: str, cycle_seconds: int = 12):
    b64_1 = encode_image(img1_path)
    b64_2 = encode_image(img2_path)

    if b64_1 and b64_2:
        css = f"""
        <style>
        @keyframes bgSwap {{
            0%, 42% {{
                background-image: linear-gradient(rgba(10, 14, 23, 0.68), rgba(10, 14, 23, 0.82)),
                                  url("data:image/png;base64,{b64_1}");
            }}
            50%, 92% {{
                background-image: linear-gradient(rgba(10, 18, 20, 0.68), rgba(10, 18, 20, 0.82)),
                                  url("data:image/png;base64,{b64_2}");
            }}
            100% {{
                background-image: linear-gradient(rgba(10, 14, 23, 0.68), rgba(10, 14, 23, 0.82)),
                                  url("data:image/png;base64,{b64_1}");
            }}
        }}
        .stApp {{
            background-size: cover;
            background-position: center;
            background-attachment: fixed;
            animation: bgSwap {cycle_seconds}s infinite ease-in-out;
        }}
        [data-testid="stSidebar"] {{
            background-color: rgba(12, 17, 26, 0.88);
        }}
        </style>
        """
        st.markdown(css, unsafe_allow_html=True)
    elif b64_1 or b64_2:
        single_b64 = b64_1 or b64_2
        css = f"""
        <style>
        .stApp {{
            background-image: linear-gradient(rgba(10, 14, 23, 0.72), rgba(10, 14, 23, 0.85)),
                              url("data:image/png;base64,{single_b64}");
            background-size: cover;
            background-position: center;
            background-attachment: fixed;
        }}
        </style>
        """
        st.markdown(css, unsafe_allow_html=True)

# Automatically crossfade between bg_blue.png and bg_teal.png every 12 seconds
set_interchanging_backgrounds("bg_blue.png", "bg_teal.png", cycle_seconds=12)

# --- 1. DATABASE INITIALIZATION (SQLite) ---
DB_FILE = "vault_v2.db"
PBKDF2_ITERATIONS = 600_000  # OWASP / Industry Standard for SHA-256

def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS meta (
            id INTEGER PRIMARY KEY,
            salt BLOB NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_password BLOB NOT NULL
        )
    """)
    c.execute("SELECT salt FROM meta WHERE id = 1")
    if c.fetchone() is None:
        salt = os.urandom(16)
        c.execute("INSERT INTO meta (id, salt) VALUES (1, ?)", (salt,))
    conn.commit()
    conn.close()

def get_salt():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT salt FROM meta WHERE id = 1")
    salt = c.fetchone()[0]
    conn.close()
    return salt

# --- 2. KEY DERIVATION (600,000 Iterations) & CSPRNG GENERATOR ---
@st.cache_data(show_spinner="Deriving 256-bit key (600,000 SHA-256 rounds)...")
def derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def generate_secure_password(length=16, use_upper=True, use_digits=True, use_symbols=True) -> str:
    alphabet = string.ascii_lowercase
    required_chars = [secrets.choice(string.ascii_lowercase)]

    if use_upper:
        alphabet += string.ascii_uppercase
        required_chars.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        alphabet += string.digits
        required_chars.append(secrets.choice(string.digits))
    if use_symbols:
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        alphabet += symbols
        required_chars.append(secrets.choice(symbols))

    remaining_length = max(0, length - len(required_chars))
    password_chars = required_chars + [secrets.choice(alphabet) for _ in range(remaining_length)]
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)

init_db()

# --- 3. STREAMLIT USER INTERFACE ---
st.title("🔐 Zero-Knowledge Encrypted Password Vault")
st.write(f"Protected with **PBKDF2-HMAC-SHA256 ({PBKDF2_ITERATIONS:,} iterations)**, **AES-128 Fernet**, and **CSPRNG (`secrets`)**.")

with st.sidebar:
    st.header("🔑 Master Key Unlock")
    st.info("Zero-Knowledge Rule: Your master password is never stored on disk. Losing it makes decryption mathematically impossible.")
    master_pw = st.text_input("Enter Master Password", type="password", placeholder="e.g., MySecretMasterKey2026!")

if not master_pw:
    st.warning("👈 Enter a **Master Password** in the left sidebar to derive your encryption key and unlock the vault.")
    st.stop()

salt = get_salt()
fernet_key = derive_fernet_key(master_pw, salt)
cipher = Fernet(fernet_key)

if "generated_pw" not in st.session_state:
    st.session_state.generated_pw = ""

tab1, tab2, tab3, tab4 = st.tabs([
    "🎲 Password Generator",
    "➕ Store Credential",
    "🔓 Decrypt Vault",
    "🔬 Security Inspector"
])

# TAB 1: Cryptographic Password Generator
with tab1:
    st.subheader("Cryptographic Password Generator (`secrets`)")
    st.write("Unlike standard `random`, Python's `secrets` module pulls true hardware entropy from your operating system.")

    col_len, col_opts = st.columns([2, 1])
    with col_len:
        pw_length = st.slider("Password Length", min_value=12, max_value=32, value=18)
    with col_opts:
        use_upper = st.checkbox("Include Uppercase (A-Z)", value=True)
        use_digits = st.checkbox("Include Numbers (0-9)", value=True)
        use_symbols = st.checkbox("Include Symbols (!@#$)", value=True)

    if st.button("Generate Strong Password", type="primary"):
        st.session_state.generated_pw = generate_secure_password(
            pw_length, use_upper, use_digits, use_symbols
        )

    if st.session_state.generated_pw:
        st.code(st.session_state.generated_pw, language="text")
        pool_size = 26 + (26 if use_upper else 0) + (10 if use_digits else 0) + (26 if use_symbols else 0)
        entropy_bits = pw_length * math.log2(pool_size)
        st.success(f"Estimated Cryptographic Entropy: **{entropy_bits:.1f} bits** (Values > 80 bits resist modern brute-force attacks).")

# TAB 2: Encrypt & Insert
with tab2:
    st.subheader("Encrypt & Save a Credential")
    col1, col2, col3 = st.columns(3)
    with col1:
        service = st.text_input("Service / Website", placeholder="e.g., GitHub")
    with col2:
        username = st.text_input("Username / Email", placeholder="student@example.com")
    with col3:
        plain_pw = st.text_input(
            "Password to Encrypt",
            value=st.session_state.generated_pw,
            type="password"
        )

    if st.button("Encrypt & Save to Database", type="primary"):
        if service and username and plain_pw:
            token = cipher.encrypt(plain_pw.encode())
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute(
                "INSERT INTO credentials (service, username, encrypted_password) VALUES (?, ?, ?)",
                (service, username, token)
            )
            conn.commit()
            conn.close()
            st.session_state.generated_pw = ""
            st.success(f"Encrypted credential for **{service}** saved securely!")
        else:
            st.error("Please fill in all three fields.")

# TAB 3: Decrypt & Read
with tab3:
    st.subheader("Decrypted Vault Entries")
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT id, service, username, encrypted_password FROM credentials")
    rows = c.fetchall()
    conn.close()

    if not rows:
        st.info("Your vault is currently empty. Generate and save a credential first.")
    else:
        for row_id, srv, user, enc_blob in rows:
            with st.expander(f"🌐 {srv} ({user})"):
                try:
                    decrypted = cipher.decrypt(enc_blob).decode()
                    st.code(decrypted, language="text")
                except InvalidToken:
                    st.error("⛔ Decryption Failed: Incorrect Master Password or tampered ciphertext.")

# TAB 4: Database Security Inspector
with tab4:
    st.subheader("🔬 What an Attacker Sees Inside `vault_v2.db`")
    st.markdown(f"* **Key Derivation Cost:** `{PBKDF2_ITERATIONS:,}` SHA-256 iterations")
    st.markdown(f"* **Stored Cryptographic Salt (Hex):** `{salt.hex()}`")
    st.markdown(f"* **Derived Session Key (RAM Only):** `{fernet_key.decode()[:18]}...` *(masked)*")

    conn = sqlite3.connect(DB_FILE)
    raw_df = pd.read_sql_query("SELECT id, service, username, encrypted_password FROM credentials", conn)
    conn.close()

    if not raw_df.empty:
        raw_df["encrypted_password"] = raw_df["encrypted_password"].apply(lambda x: x.decode("utf-8", errors="ignore"))
        st.dataframe(raw_df, use_container_width=True)
    else:
        st.info("Save a password in Tab 2 to inspect its raw encrypted ciphertext here.")
