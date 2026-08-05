import sqlite3

conn = sqlite3.connect("database.db")
cursor = conn.cursor()

# Users Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
)
""")

# Attack Logs Table
cursor.execute("""
CREATE TABLE IF NOT EXISTS attack_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_input TEXT NOT NULL,
    attack_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
""")

conn.commit()

# Verify tables
cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
print("Tables:", cursor.fetchall())

conn.close()

print("Database Created Successfully")