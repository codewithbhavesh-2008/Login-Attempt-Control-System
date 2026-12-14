import datetime
import hashlib
import hmac
import os
import sqlite3
import time

DB_FILE = "userdata.db"
LOG_FILE = "login_attempts.log"

MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 5 * 60  # 5 minutes
PBKDF2_ITERATIONS = 100_000


def init_db(db_path: str = DB_FILE) -> None:
    """Create the SQLite users table with columns for salted hashes and lockout state."""
    query = (
        "CREATE TABLE IF NOT EXISTS user_data ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "username TEXT UNIQUE NOT NULL, "
        "salt BLOB NOT NULL, "
        "password_hash BLOB NOT NULL, "
        "failed_attempts INTEGER NOT NULL DEFAULT 0, "
        "locked_until REAL NOT NULL DEFAULT 0.0)"
    )
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(query)
        conn.commit()


def hash_password(password: str, salt: bytes = None) -> tuple:
    """Generate a random 16-byte salt (if none provided) and derive a PBKDF2-HMAC-SHA256 hash."""
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt, pwd_hash


def register_user(username: str, password: str, db_path: str = DB_FILE) -> bool:
    """Register a user with a salted password hash. Returns False if username already exists."""
    salt, pwd_hash = hash_password(password)
    sql = "INSERT INTO user_data (username, salt, password_hash) VALUES (?, ?, ?)"
    try:
        with sqlite3.connect(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(sql, (username, salt, pwd_hash))
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def log_attempt(username: str, success: bool, detail: str = "", log_path: str = LOG_FILE) -> None:
    """Append timestamped login attempt records to a log file."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status = "SUCCESS" if success else "FAILURE"
    extra = f" | {detail}" if detail else ""
    with open(log_path, "a", encoding="utf-8") as log_file:
        log_file.write(f"[{timestamp}] user='{username}' status={status}{extra}\n")


def format_duration(seconds: float) -> str:
    """Format remaining lockout duration into minutes and seconds."""
    remaining = max(1, int(round(seconds)))
    minutes, secs = divmod(remaining, 60)
    if minutes > 0:
        return f"{minutes} minute(s) and {secs} second(s)"
    return f"{secs} second(s)"


def login(
    username: str,
    password: str,
    db_path: str = DB_FILE,
    log_path: str = LOG_FILE,
    lockout_seconds: int = LOCKOUT_SECONDS,
) -> tuple:
    """Authenticate a user with lockout enforcement and constant-time hash comparison."""
    generic_error = "Invalid username or password."
    now = time.time()

    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        select_sql = "SELECT id, salt, password_hash, failed_attempts, locked_until FROM user_data WHERE username = ?"
        cursor.execute(select_sql, (username,))
        row = cursor.fetchone()

        # Unknown username: run a dummy PBKDF2 hash to prevent timing-based username enumeration
        if row is None:
            dummy_salt = b"\x00" * 16
            _, dummy_hash = hash_password(password, dummy_salt)
            hmac.compare_digest(dummy_hash, dummy_hash)
            log_attempt(username, False, "Invalid credentials", log_path)
            return False, generic_error

        user_id, salt, stored_hash, failed_attempts, locked_until = row

        # Check whether the account is currently locked
        if now < locked_until:
            remaining = locked_until - now
            log_attempt(username, False, "Account locked", log_path)
            return False, f"Account is locked. Try again in {format_duration(remaining)}."

        # Verify password using constant-time comparison
        _, candidate_hash = hash_password(password, salt)
        if hmac.compare_digest(candidate_hash, stored_hash):
            reset_sql = "UPDATE user_data SET failed_attempts = 0, locked_until = 0.0 WHERE id = ?"
            cursor.execute(reset_sql, (user_id,))
            conn.commit()
            log_attempt(username, True, "Authenticated", log_path)
            return True, "Login successful."

        # Password was wrong: increment failure counter
        failed_attempts += 1
        if failed_attempts >= MAX_ATTEMPTS:
            new_locked_until = now + lockout_seconds
            lock_sql = "UPDATE user_data SET failed_attempts = ?, locked_until = ? WHERE id = ?"
            cursor.execute(lock_sql, (failed_attempts, new_locked_until, user_id))
            conn.commit()
            log_attempt(username, False, "Max attempts reached - account locked", log_path)
            msg = (
                f"Account locked due to {MAX_ATTEMPTS} failed attempts. "
                f"Try again in {format_duration(lockout_seconds)}."
            )
            return False, msg

        fail_sql = "UPDATE user_data SET failed_attempts = ? WHERE id = ?"
        cursor.execute(fail_sql, (failed_attempts, user_id))
        conn.commit()
        log_attempt(username, False, f"Invalid credentials (attempt {failed_attempts}/{MAX_ATTEMPTS})", log_path)
        return False, generic_error


def run_automated_tests() -> None:
    """Verify lockout behavior, refusal during lock, and recovery after expiration."""
    test_db = "test_userdata.db"
    test_log = "test_login_attempts.log"

    for f in (test_db, test_log):
        if os.path.exists(f):
            os.remove(f)

    init_db(test_db)
    register_user("neural9", "NeuralPassword!23", db_path=test_db)

    print("--- Running Automated Security & Lockout Tests ---")

    # 1. Verify identical error message for unknown user vs. wrong password
    _, msg_unknown = login("nonexistent_user", "WrongPass", db_path=test_db, log_path=test_log)
    _, msg_wrong_pw = login("neural9", "WrongPass1", db_path=test_db, log_path=test_log, lockout_seconds=2)
    assert msg_unknown == msg_wrong_pw == "Invalid username or password."
    print("[PASS] Unknown username and wrong password return identical error messages.")

    # 2. Trigger lockout on 3rd wrong attempt (using 2-second test lockout)
    login("neural9", "WrongPass2", db_path=test_db, log_path=test_log, lockout_seconds=2)
    ok_3, msg_3 = login("neural9", "WrongPass3", db_path=test_db, log_path=test_log, lockout_seconds=2)
    assert not ok_3 and "locked" in msg_3.lower()
    print(f"[PASS] 3rd wrong attempt locked account: {msg_3}")

    # 3. Refuse even the CORRECT password while locked
    ok_during_lock, msg_during_lock = login(
        "neural9", "NeuralPassword!23", db_path=test_db, log_path=test_log, lockout_seconds=2
    )
    assert not ok_during_lock and "locked" in msg_during_lock.lower()
    print(f"[PASS] Correct password refused during lock: {msg_during_lock}")

    # 4. Wait for lock to expire and verify login succeeds and resets counter
    time.sleep(2.1)
    ok_after, msg_after = login(
        "neural9", "NeuralPassword!23", db_path=test_db, log_path=test_log, lockout_seconds=2
    )
    assert ok_after and msg_after == "Login successful."
    print(f"[PASS] Login succeeded after lock expired: {msg_after}")

    # Cleanup test artifacts
    os.remove(test_db)
    os.remove(test_log)
    print("--- All Automated Tests Passed ---\n")


def interactive_cli() -> None:
    """Interactive terminal prompt for testing the login control system."""
    init_db()
    sample_users = {
        "Mike": "mikepassword",
        "John": "mycatisgreat777",
        "Striker99": "ilikestriking",
        "neural9": "neuralpassword",
    }
    for user, pwd in sample_users.items():
        register_user(user, pwd)

    print("=== Login Attempt Control System (5-Minute Lockout) ===")
    print("Seeded users: Mike, John, Striker99, neural9 (type 'exit' as username to quit)\n")

    while True:
        username = input("Username: ").strip()
        if username.lower() == "exit":
            break
        password = input("Password: ").strip()
        _, message = login(username, password)
        print(f"-> {message}\n")


if __name__ == "__main__":
    run_automated_tests()
    interactive_cli()
