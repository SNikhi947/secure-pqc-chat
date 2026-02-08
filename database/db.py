import sqlite3

def get_db():
    conn = sqlite3.connect("pqc_chat.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password_hash TEXT,
        public_key TEXT,
        private_key_enc TEXT,
        online INTEGER,
        last_active DATETIME
    );

    CREATE TABLE IF NOT EXISTS chat_requests(
        id INTEGER PRIMARY KEY,
        sender_id INTEGER,
        receiver_id INTEGER,
        status TEXT DEFAULT 'pending', -- pending, accepted, rejected
        timestamp DATETIME,
        UNIQUE(sender_id, receiver_id)
    );

    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY,
        sender_id INTEGER,
        receiver_id INTEGER,
        ciphertext TEXT,
        iv TEXT,
        encrypted_session_key TEXT, -- CRITICAL: Stores the key encrypted with RSA so receiver can open it
        pqc_capsule TEXT,          -- Stores the simulated Quantum capsule
        timestamp DATETIME
    );
    """)
    db.commit()