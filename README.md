# Login Attempt Control System

A Python authentication system backed by SQLite that protects user accounts against brute-force attacks using salted PBKDF2-HMAC-SHA256 password hashes, constant-time digest comparison, and time-based account lockouts.

## Security Rules Implemented
1. **Salted Password Hashing:** Passwords are never stored in plain text. Each user receives a unique 16-byte cryptographic salt (`os.urandom(16)`) hashed with `hashlib.pbkdf2_hmac('sha256', ..., 100_000)` and verified via `hmac.compare_digest`.
2. **3-Strike Account Lockout:** Three consecutive failed password attempts lock the account for **5 minutes (300 seconds)** and display the remaining lockout duration.
3. **Counter Reset:** A successful login resets `failed_attempts` to `0` and clears any active lockout timestamp.
4. **Anti-Enumeration:** Unknown usernames and incorrect passwords return the exact same message (`Invalid username or password.`) and execute a dummy PBKDF2 computation to prevent timing leaks.
5. **Audit Logging:** Every login attempt is appended to `login_attempts.log` with a UTC timestamp, username, and `SUCCESS`/`FAILURE` status.

## Prerequisites & How to Run
Requires **Python 3.10+** (uses only the Python standard library; no third-party packages required).

1. Clone this repository and navigate into the project directory:
   ```bash
   git clone <your-repo-url>
   cd <your-repo-folder>
   ```
2. Run the Python script (use quotes around the filename because of spaces):
   ```bash
   python "Login Attempt Control System.py"
   ```

When executed, the program first runs an automated security verification test suite and then launches an interactive terminal login prompt pre-seeded with sample accounts (`Mike`, `John`, `Striker99`, and `neural9`).

## Test Results
All automated verification checks passed:
- **Anti-Enumeration Check (`[PASS]`):** Verified that non-existent usernames and invalid passwords both return `"Invalid username or password."`.
- **Lockout Enforcement (`[PASS]`):** Verified that 3 consecutive wrong passwords lock the account and report the remaining lockout duration.
- **Lockout Strictness (`[PASS]`):** Verified that submitting the valid password while the lock is active is refused.
- **Lockout Expiration & Reset (`[PASS]`):** Verified that once the lock timer expires, logging in with the valid password succeeds and resets the failure counter to zero.
