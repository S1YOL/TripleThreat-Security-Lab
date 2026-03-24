"""
detector.py -- Regex-based SQL injection & XSS detection engine.

35 signatures across 9 categories.  Used by the lab's detection-engine tab
and also called on every login / comment to compute a risk score for the
security dashboard.
"""

import re

# ── Signature definitions ───────────────────────────────────────────────────

SIGNATURES = [
    # ── AUTH_BYPASS (6) ─────────────────────────────────────────────────────
    {
        "id": "AUTH-001",
        "category": "AUTH_BYPASS",
        "weight": 10,
        "description": "OR-based authentication bypass (OR '1'='1')",
        "pattern": r"'\s*OR\s+'[^']*'\s*=\s*'[^']*'",
    },
    {
        "id": "AUTH-002",
        "category": "AUTH_BYPASS",
        "weight": 9,
        "description": "Comment-based password bypass (admin'--)",
        "pattern": r"'\s*--",
    },
    {
        "id": "AUTH-003",
        "category": "AUTH_BYPASS",
        "weight": 8,
        "description": "OR 1=1 numeric bypass",
        "pattern": r"'\s*OR\s+1\s*=\s*1",
    },
    {
        "id": "AUTH-004",
        "category": "AUTH_BYPASS",
        "weight": 7,
        "description": "OR true boolean bypass",
        "pattern": r"'\s*OR\s+true",
    },
    {
        "id": "AUTH-005",
        "category": "AUTH_BYPASS",
        "weight": 8,
        "description": "Double-dash comment after quote",
        "pattern": r"'\s*;\s*--",
    },
    {
        "id": "AUTH-006",
        "category": "AUTH_BYPASS",
        "weight": 7,
        "description": "Hash comment after injection (#)",
        "pattern": r"'\s*#",
    },

    # ── UNION_ATTACK (4) ───────────────────────────────────────────────────
    {
        "id": "UNION-001",
        "category": "UNION_ATTACK",
        "weight": 10,
        "description": "UNION SELECT data extraction",
        "pattern": r"UNION\s+(ALL\s+)?SELECT",
    },
    {
        "id": "UNION-002",
        "category": "UNION_ATTACK",
        "weight": 8,
        "description": "UNION with column count probe (NULL padding)",
        "pattern": r"UNION\s+SELECT\s+NULL",
    },
    {
        "id": "UNION-003",
        "category": "UNION_ATTACK",
        "weight": 9,
        "description": "UNION extracting password fields",
        "pattern": r"UNION\s+SELECT\s+.*password",
    },
    {
        "id": "UNION-004",
        "category": "UNION_ATTACK",
        "weight": 8,
        "description": "UNION extracting from users table",
        "pattern": r"UNION\s+SELECT\s+.*FROM\s+users",
    },

    # ── BLIND_BOOLEAN (4) ──────────────────────────────────────────────────
    {
        "id": "BLIND-001",
        "category": "BLIND_BOOLEAN",
        "weight": 7,
        "description": "Boolean-based blind probe (AND '1'='1')",
        "pattern": r"AND\s+'[^']*'\s*=\s*'[^']*'",
    },
    {
        "id": "BLIND-002",
        "category": "BLIND_BOOLEAN",
        "weight": 8,
        "description": "SUBSTRING / SUBSTR extraction",
        "pattern": r"SUBSTR(ING)?\s*\(",
    },
    {
        "id": "BLIND-003",
        "category": "BLIND_BOOLEAN",
        "weight": 7,
        "description": "ASCII / UNICODE character extraction",
        "pattern": r"(ASCII|UNICODE)\s*\(",
    },
    {
        "id": "BLIND-004",
        "category": "BLIND_BOOLEAN",
        "weight": 6,
        "description": "CASE WHEN conditional probe",
        "pattern": r"CASE\s+WHEN\s+",
    },

    # ── BLIND_TIME (4) ────────────────────────────────────────────────────
    {
        "id": "TIME-001",
        "category": "BLIND_TIME",
        "weight": 9,
        "description": "Time-based blind via SLEEP()",
        "pattern": r"SLEEP\s*\(",
    },
    {
        "id": "TIME-002",
        "category": "BLIND_TIME",
        "weight": 9,
        "description": "Time-based blind via BENCHMARK()",
        "pattern": r"BENCHMARK\s*\(",
    },
    {
        "id": "TIME-003",
        "category": "BLIND_TIME",
        "weight": 9,
        "description": "Time-based blind via WAITFOR DELAY",
        "pattern": r"WAITFOR\s+DELAY",
    },
    {
        "id": "TIME-004",
        "category": "BLIND_TIME",
        "weight": 8,
        "description": "SQLite CPU delay via randomblob()",
        "pattern": r"randomblob\s*\(",
    },

    # ── ERROR_BASED (4) ───────────────────────────────────────────────────
    {
        "id": "ERR-001",
        "category": "ERROR_BASED",
        "weight": 8,
        "description": "CAST/CONVERT type coercion for error extraction",
        "pattern": r"(CAST|CONVERT)\s*\(",
    },
    {
        "id": "ERR-002",
        "category": "ERROR_BASED",
        "weight": 7,
        "description": "EXTRACTVALUE / UPDATEXML error oracle",
        "pattern": r"(EXTRACTVALUE|UPDATEXML)\s*\(",
    },
    {
        "id": "ERR-003",
        "category": "ERROR_BASED",
        "weight": 7,
        "description": "GROUP BY / HAVING error extraction",
        "pattern": r"(GROUP\s+BY|HAVING)\s+",
    },
    {
        "id": "ERR-004",
        "category": "ERROR_BASED",
        "weight": 6,
        "description": "Double-query error probe (quote-and-cast)",
        "pattern": r"'\s*AND\s+(CAST|CONVERT)\s*\(",
    },

    # ── SCHEMA_ENUM (3) ───────────────────────────────────────────────────
    {
        "id": "SCHEMA-001",
        "category": "SCHEMA_ENUM",
        "weight": 8,
        "description": "SQLite schema enumeration (sqlite_master)",
        "pattern": r"sqlite_master",
    },
    {
        "id": "SCHEMA-002",
        "category": "SCHEMA_ENUM",
        "weight": 8,
        "description": "MySQL/Postgres schema enumeration (information_schema)",
        "pattern": r"information_schema",
    },
    {
        "id": "SCHEMA-003",
        "category": "SCHEMA_ENUM",
        "weight": 7,
        "description": "Table enumeration via sys.tables or pg_tables",
        "pattern": r"(sys\.tables|pg_tables|pg_catalog)",
    },

    # ── STACKED (3) ──────────────────────────────────────────────────────
    {
        "id": "STACK-001",
        "category": "STACKED",
        "weight": 10,
        "description": "DROP TABLE destructive attack",
        "pattern": r"DROP\s+TABLE",
    },
    {
        "id": "STACK-002",
        "category": "STACKED",
        "weight": 9,
        "description": "Stacked query via semicolon ('; <statement>)",
        "pattern": r"';\s*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)",
    },
    {
        "id": "STACK-003",
        "category": "STACKED",
        "weight": 8,
        "description": "ALTER TABLE schema modification",
        "pattern": r"ALTER\s+TABLE",
    },

    # ── XSS (4) ──────────────────────────────────────────────────────────
    {
        "id": "XSS-001",
        "category": "XSS",
        "weight": 9,
        "description": "Script tag injection",
        "pattern": r"<\s*script[\s>]",
    },
    {
        "id": "XSS-002",
        "category": "XSS",
        "weight": 8,
        "description": "Event handler injection (onerror, onload, etc.)",
        "pattern": r"on(error|load|click|mouseover|focus|blur)\s*=",
    },
    {
        "id": "XSS-003",
        "category": "XSS",
        "weight": 8,
        "description": "JavaScript URI injection (javascript:)",
        "pattern": r"javascript\s*:",
    },
    {
        "id": "XSS-004",
        "category": "XSS",
        "weight": 7,
        "description": "SVG/object/embed/iframe injection",
        "pattern": r"<\s*(svg|object|embed|iframe)[\s>]",
    },

    # ── GENERIC (3) ──────────────────────────────────────────────────────
    {
        "id": "GEN-001",
        "category": "GENERIC",
        "weight": 5,
        "description": "Single-quote followed by SQL keyword",
        "pattern": r"'\s*(AND|OR|UNION|SELECT|INSERT|UPDATE|DELETE|DROP)\b",
    },
    {
        "id": "GEN-002",
        "category": "GENERIC",
        "weight": 4,
        "description": "Multiple single-quotes (quote balancing attempt)",
        "pattern": r"'{2,}",
    },
    {
        "id": "GEN-003",
        "category": "GENERIC",
        "weight": 3,
        "description": "SQL comment sequences (-- or /* */)",
        "pattern": r"(--\s|/\*.*\*/)",
    },
]


# ── Compile patterns once ───────────────────────────────────────────────────

for sig in SIGNATURES:
    sig["_compiled"] = re.compile(sig["pattern"], re.IGNORECASE)


# ── Analysis ────────────────────────────────────────────────────────────────

def analyze(text):
    """
    Run *text* against all signatures.

    Returns dict:
        score       -- int 0..100
        risk_level  -- NONE | LOW | MEDIUM | HIGH | CRITICAL
        categories  -- list of unique matched category strings
        matches     -- list of matched signature dicts (id, category, weight, description, pattern)
        all_signatures -- full signature library (for the UI)
    """
    if not text:
        return {
            "score": 0,
            "risk_level": "NONE",
            "categories": [],
            "matches": [],
            "all_signatures": _public_sigs(),
        }

    matches = []
    for sig in SIGNATURES:
        if sig["_compiled"].search(text):
            matches.append({
                "id": sig["id"],
                "category": sig["category"],
                "weight": sig["weight"],
                "description": sig["description"],
                "pattern": sig["pattern"],
            })

    # Score calculation: each weight-10 match = 30 pts, scaled linearly.
    # Multiple matches stack with diminishing returns.
    if not matches:
        score = 0
    else:
        raw = 0
        sorted_matches = sorted(matches, key=lambda m: m["weight"], reverse=True)
        for i, m in enumerate(sorted_matches):
            contribution = (m["weight"] / 10.0) * 30
            # Diminishing returns: each subsequent match contributes less
            diminish = 1.0 / (1 + i * 0.5)
            raw += contribution * diminish
        score = min(int(round(raw)), 100)

    # Risk level
    if score == 0:
        risk_level = "NONE"
    elif score < 25:
        risk_level = "LOW"
    elif score < 50:
        risk_level = "MEDIUM"
    elif score < 75:
        risk_level = "HIGH"
    else:
        risk_level = "CRITICAL"

    categories = list(dict.fromkeys(m["category"] for m in matches))

    return {
        "score": score,
        "risk_level": risk_level,
        "categories": categories,
        "matches": matches,
        "all_signatures": _public_sigs(),
    }


def _public_sigs():
    """Return signatures without compiled regex objects."""
    return [
        {
            "id": s["id"],
            "category": s["category"],
            "weight": s["weight"],
            "description": s["description"],
            "pattern": s["pattern"],
        }
        for s in SIGNATURES
    ]


def risk_color(level):
    """Return a CSS color string for the given risk level."""
    colors = {
        "NONE":     "#8b949e",
        "LOW":      "#d29922",
        "MEDIUM":   "#f97316",
        "HIGH":     "#f85149",
        "CRITICAL": "#ff0000",
    }
    return colors.get(level, "#8b949e")
