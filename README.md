# 🔐 Zero-Knowledge Encrypted Password Vault (`password.vault`)

A zero-knowledge credential manager and cryptographic security demonstrator built with **Python**, **SQLite**, **Cryptography (Fernet)**, and **Streamlit**.

**Live Interactive Web App:** *https://password-vault01.streamlit.app/*

[#cryptography](https://github.com/topics/cryptography)
[#zero-knowledge](https://github.com/topics/zero-knowledge)
[#python](https://github.com/topics/python)
[#streamlit](https://github.com/topics/streamlit)
[#cybersecurity](https://github.com/topics/cybersecurity)

---

## 🎯 Project Overview & Security Architecture
Most basic password projects store credentials in plain text or rely on weak, unsalted hashes. This project implements an end-to-end **Zero-Knowledge Architecture** aligned with modern OWASP security standards—meaning your master password is **never** written to disk and exists strictly in temporary session memory (RAM).

### Core Cryptographic Pipeline
1. **Cryptographic Salting (`os.urandom`):** Generates a 128-bit (16-byte) hardware-random salt upon database initialization to neutralize pre-computed Rainbow Table attacks.
2. **Key Stretching (`PBKDF2HMAC` + `SHA-256`):** Derives a 256-bit cryptographic session key from the master password using **600,000 iterations** of HMAC-SHA256, imposing a heavy computational cost against brute-force guessing.
3. **Authenticated Encryption (`Fernet`: AES-128-CBC + HMAC-SHA256):**
   * **Confidentiality:** Encrypts credentials using AES-128 in CBC mode with a unique 128-bit Initialization Vector (IV) per entry.
   * **Integrity:** Signs every ciphertext token with HMAC-SHA256 so any database tampering or wrong master password immediately triggers an `InvalidToken` rejection.
4. **CSPRNG Password Generator (`secrets` Module):** Uses OS-level cryptographic entropy (`secrets.choice` and `SystemRandom`) rather than predictable pseudo-random generators (`random`), calculating live **Shannon Entropy in bits** (\(E = L \times \log_2(N)\)).
5. **SQL Injection Defense:** Uses parameterized SQLite queries (`?` placeholders) for all database reads and writes.

---

## 🖥️ Application Features
* **🎲 Cryptographic Password Generator:** Customizes password length (12–32 characters) and character sets while calculating real-time bit entropy.
* **➕ Encrypted Storage:** Automatically populates newly generated passwords, encrypts them in memory, and clears plaintext state immediately after insertion.
* **🔓 Authenticated Decryption:** Verifies HMAC signatures before decrypting stored credentials for the active master key.
* **🔬 Database Security Inspector:** A live "under-the-hood" tab displaying the stored hexadecimal salt, iteration work factor, and raw `gAAAAAB...` ciphertext stored inside SQLite.

---

## 🛠️ Tech Stack
* **Language:** Python 3
* **Cryptography:** `cryptography` (`PBKDF2HMAC`, `Fernet`), `secrets`, `os`
* **Database:** SQLite3 (Parameterized SQL)
* **Frontend & Data:** Streamlit, Pandas

---

## 📂 Repository Structure
```text
password.vault/
├── app.py              # Streamlit UI, PBKDF2 key derivation, Fernet cipher, and SQLite logic
├── requirements.txt    # Python dependencies (streamlit, pandas, cryptography)
├── .gitignore          # Excludes Python cache and local SQLite test files (*.db)
├── LICENSE             # MIT License
└── README.md           # Cryptographic architecture and setup documentation
```

---

## 🚀 How to Run Locally

1. **Clone the repository:**
   ```bash
   git clone https://github.com/YOUR-USERNAME/password.vault.git
   cd password.vault
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Launch the application:**
   ```bash
   streamlit run app.py
   ```

---

## 📄 License
This project is open-source and available under the [MIT License](LICENSE).
