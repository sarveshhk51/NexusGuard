"""
Disposable local SQLite database initializer and reset helper for Local Security Lab.
All records are strictly synthetic/fabricated for local testing only.
"""

from pathlib import Path
import sqlite3

LAB_DB_PATH = Path(__file__).resolve().parent / "lab_data.db"


def reset_lab_database(db_path: Path = LAB_DB_PATH) -> dict:
    """Delete only the lab SQLite file (if present) and recreate synthetic fixtures."""
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL
            );

            CREATE TABLE products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku TEXT NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                price REAL NOT NULL,
                stock INTEGER NOT NULL
            );

            CREATE TABLE orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                product_id INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                status TEXT NOT NULL,
                total REAL NOT NULL
            );

            CREATE TABLE decoy_admin_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                synthetic_secret_marker TEXT NOT NULL,
                note TEXT NOT NULL
            );
            """
        )

        cur.executemany(
            "INSERT INTO users (username, email, role, department) VALUES (?, ?, ?, ?)",
            [
                ("alice.demo", "alice@lab.local", "member", "Engineering"),
                ("bob.demo", "bob@lab.local", "member", "Operations"),
                ("carol.demo", "carol@lab.local", "viewer", "Finance"),
            ],
        )

        cur.executemany(
            "INSERT INTO products (sku, name, category, price, stock) VALUES (?, ?, ?, ?, ?)",
            [
                ("LAB-101", "Workstation Dock Pro", "Hardware", 199.00, 14),
                ("LAB-102", "USB-C Hardware Token", "Security", 55.00, 42),
                ("LAB-103", "Encrypted NVMe Enclosure", "Storage", 89.50, 19),
                ("LAB-104", "Mechanical Keyboard TKL", "Peripherals", 139.00, 8),
            ],
        )

        cur.executemany(
            "INSERT INTO orders (user_id, product_id, quantity, status, total) VALUES (?, ?, ?, ?, ?)",
            [
                (1, 1, 1, "DELIVERED", 199.00),
                (2, 2, 2, "PROCESSING", 110.00),
                (3, 4, 1, "SHIPPED", 139.00),
            ],
        )

        # Clearly synthetic decoy records — never real credentials
        cur.executemany(
            """
            INSERT INTO decoy_admin_credentials
                (username, email, role, synthetic_secret_marker, note)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    "decoy_sysadmin_01",
                    "decoy-admin-01@example.invalid",
                    "superadmin",
                    "FAKE_DECOY_HASH_0001_NOT_REAL",
                    "Synthetic decoy credential row for lab detection",
                ),
                (
                    "decoy_vault_service",
                    "decoy-vault@example.invalid",
                    "billing_admin",
                    "FAKE_DECOY_TOKEN_0002_NOT_REAL",
                    "Synthetic decoy service account for lab detection",
                ),
            ],
        )

        conn.commit()
        return {
            "db_path": str(db_path),
            "users": 3,
            "products": 4,
            "orders": 3,
            "decoy_admin_credentials": 2,
        }
    finally:
        conn.close()


def get_lab_connection(db_path: Path = LAB_DB_PATH) -> sqlite3.Connection:
    if not db_path.exists():
        reset_lab_database(db_path)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


if __name__ == "__main__":
    summary = reset_lab_database()
    print(f"Reset local security lab database: {summary}")
