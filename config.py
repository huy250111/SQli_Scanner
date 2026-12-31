from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

# --- Runtime ---
TIMEOUT = 10.0
MAX_RETRIES = 1          # chỉ cho lỗi kết nối; tắt cho nhóm timing và POST
REQUEST_DELAY = 0.3      # giây, giữa các request (không áp dụng cho timing)
USER_AGENT = "sqli-scanner/2.0 (lab-only)"

# --- Ngân sách ---
MAX_REQUESTS_PER_SCAN = 300
MAX_UNION_COLUMNS = 8
MAX_BATCH_TARGETS = 20
MAX_BATCH_TOTAL_REQUESTS = 2000

# --- Phạm vi lab ---
ALLOWED_METHODS = ("GET", "POST")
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

# --- Vị trí chèn & payload ---
INJECTION_LOCATIONS = ("query", "form", "json", "jsonptr", "multipart", "header", "cookie", "path")
DEFAULT_INJECTION_LOCATION = "query"
POST_CONTENT_TYPES = ("form", "json", "multipart")
PAYLOAD_PROFILES = ("auto", "mysql", "postgresql", "mssql", "sqlite", "oracle")
PAYLOAD_CONTEXTS = (
    "auto",
    "single_quote",
    "double_quote",
    "numeric",
    "paren",
    "paren2",
    "like",
    "order_by",
    "in_clause",
)

# --- Giới hạn đầu vào (bytes, trừ khi tên nêu rõ) ---
MAX_HTTP_REQUEST_BYTES = 32768
MAX_REQUEST_BASE64_CHARS = 43692
MAX_API_ENVELOPE_BYTES = 65536
MAX_HTTP_HEADERS = 64
MAX_HTTP_HEADER_LINE_BYTES = 8192
MAX_JSON_DEPTH = 32
MAX_MULTIPART_PARTS = 32
MAX_MULTIPART_FILE_BYTES = 16384

# --- Payload tùy chỉnh ---
MAX_CUSTOM_PAYLOADS = 50
MAX_CUSTOM_PAYLOAD_LEN = 200

# --- Dấu hiệu WAF / bộ lọc đầu vào ---
WAF_BLOCK_STATUS_CODES = (403, 406, 429, 503)
WAF_BLOCK_PATTERNS = (
    r"access denied",
    r"request blocked",
    r"blocked by (?:cloudflare|akamai|modsecurity|incapsula|sucuri)",
    r"modsecurity",
    r"web application firewall",
    r"sql injection (?:detected|attempt|blocked)",
    r"not acceptable",
    r"attention required! \| cloudflare",
    r"request rejected",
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
TIMING_DIFFERENTIAL_MIN_GAP = 1.0               # chênh median SLEEP(3)-SLEEP(1)
SIMILARITY_HIGH_THRESHOLD = 0.95
SIMILARITY_LOW_THRESHOLD = 0.85

# --- Báo cáo & log ---
OUTPUT_DIR = PROJECT_ROOT / "results"
LOG_DIR = PROJECT_ROOT / "logs"
REDACT_HEADERS = ("Cookie", "Set-Cookie", "Authorization", "X-Api-Key")
MAX_COOKIE_FILE_BYTES = 64 * 1024

# --- Mẫu lỗi SQL theo DBMS ---
SQL_ERROR_PATTERNS = {
    "mysql": [
        r"SQL syntax.*MySQL",
        r"You have an error in your SQL syntax",
        r"check the manual that corresponds to your (MySQL|MariaDB) server version",
        r"Warning.*\Wmysql_",
        r"Warning.*\Wmysqli_",
        r"MySqlException",
        r"mysqli_sql_exception",
        r"MariaDB.*syntax",
        r"Unclosed quotation mark after the character string",
        r"PDOException",
        r"SQLSTATE\[[0-9A-Z]{5}\]",
        r"SQLSTATE\s*[:=]",
    ],
    "postgresql": [
        r"PostgreSQL.*ERROR",
        r"Warning.*\Wpg_",
        r"valid PostgreSQL result",
        r"syntax error at or near",
        r"unterminated quoted string",
        r"Npgsql\.",
        r"pg_query\(\):",
        r"psycopg2\.",
        r"PG::SyntaxError",
    ],
    "mssql": [
        r"Driver.* SQL[\-\_\ ]*Server",
        r"OLE DB.* SQL Server",
        r"SQL Server.*Driver",
        r"Warning.*\Wmssql_",
        r"Microsoft SQL Native Client error",
        r"System\.Data\.SqlClient",
        r"SqlException",
        r"Incorrect syntax near",
        r"Unclosed quotation mark",
    ],
    "sqlite": [
        r"SQLite/JDBCDriver",
        r"SQLite\.Exception",
        r"System\.Data\.SQLite\.SQLiteException",
        r"sqlite3\.(OperationalError|DatabaseError|ProgrammingError)",
        r"SQLiteException",
        r'near "[^"]*": syntax error',
        r"no such (table|column)",
        r"unrecognized token",
    ],
    "oracle": [
        r"\bORA-\d{5}\b",
        r"\bORA-\d{3,5}\b",
        r"Oracle error",
        r"quoted string not properly terminated",
        r"SQL command not properly ended",
        r"missing keyword",
        r"ORA-\d{5}:\s*",
    ],
}
