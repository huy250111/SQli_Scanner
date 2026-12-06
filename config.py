"""Cấu hình tập trung cho SQLi-Scanner (lab-only, V1)."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

# --- Runtime ---
TIMEOUT = 10.0
MAX_RETRIES = 1          # chỉ cho lỗi kết nối; tắt cho nhóm timing
REQUEST_DELAY = 0.3      # giây, giữa các request (không áp dụng cho timing)
USER_AGENT = "sqli-scanner/1.0 (lab-only)"

# --- Ngân sách ---
MAX_REQUESTS_PER_SCAN = 100
MAX_UNION_COLUMNS = 8

# --- Phạm vi lab (chỉnh theo môi trường của bạn) ---
ALLOWED_METHODS = ("GET",)
ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = (80, 443, 8080)
ALLOWED_HOSTS = ()                              # rỗng: chỉ dựa vào CIDR
ALLOW_LOOPBACK = False                          # bật có chủ đích nếu DVWA local
# Toàn bộ RFC 1918
ALLOWED_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)
# --- Chính sách tham số ---
DUPLICATE_PARAM_POLICY = "reject"               # "reject" | "all"

# --- Lấy mẫu ---
BASELINE_SAMPLES = 3
TIMING_SAMPLES = 3
BOOLEAN_ROUNDS = 2

# --- Ngưỡng phát hiện ---
TIMING_DELTA_THRESHOLD = 0.75                   # giây trên baseline.median
TIMING_MAD_MULT = 5.0
SIMILARITY_HIGH_THRESHOLD = 0.95
SIMILARITY_LOW_THRESHOLD = 0.85

# --- Báo cáo & log ---
OUTPUT_DIR = PROJECT_ROOT / "results"
LOG_DIR = PROJECT_ROOT / "logs"
REDACT_HEADERS = ("Cookie", "Set-Cookie", "Authorization", "X-Api-Key")

# --- Mẫu lỗi SQL theo DBMS ---
SQL_ERROR_PATTERNS = {
    "mysql": [
        r"SQL syntax.*MySQL",
        r"MySQL error\b",
        r"Warning.*\Wmysql_",
        r"MySqlException",
        r"check the manual that corresponds to your (MySQL|MariaDB) server version",
        r"Unclosed quotation mark after the character string",
    ],
    "postgresql": [
        r"PostgreSQL.*ERROR",
        r"Warning.*\Wpg_",
        r"valid PostgreSQL result",
        r"Npgsql\.",
        r"pg_query\(\):",
    ],
    "mssql": [
        r"Driver.* SQL[\-\_\ ]*Server",
        r"OLE DB.* SQL Server",
        r"SQL Server.*Driver",
        r"Warning.*\Wmssql_",
        r"Microsoft SQL Native Client error",
    ],
    "sqlite": [
        r"SQLite/JDBCDriver",
        r"SQLite\.Exception",
        r"System\.Data\.SQLite\.SQLiteException",
        r"sqlite3\.",
    ],
    "oracle": [
        r"\bORA-\d{5}\b",
        r"Oracle error",
        r"quoted string not properly terminated",
    ],
}