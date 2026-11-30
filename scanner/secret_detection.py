import re

PATTERNS = {
    "SEC-01": re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "SEC-03": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|sk-(?:proj-)?[A-Za-z0-9_-]{24,})"),
    "SEC-04": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
}
ASSIGN = re.compile(
    r"""(?ix)(?<![\w.-])["']?(?P<key>(?:[\w-]*(?:password|passwd|api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?(?:access[_-]?)?key)|token))["']?\s*[:=]\s*"""
    r"""(?:"(?P<double>(?:\\.|[^"\\])*)"|'(?P<single>[^']*)'|(?P<bare>[^\s,}\]#]+))"""
)
REFERENCES = (
    "$",
    "{{",
    "!",
    "var.",
    "local.",
    "data.",
    "aws_",
    "module.",
    "vault.",
    "secretkeyref",
    "getatt",
    "ref:",
    "secretsmanager:",
    "arn:",
    "<",
    "changeme",
    "example",
    "placeholder",
    "redacted",
)


def detect(path, source):
    found = []
    for line, text in enumerate(source.splitlines(), 1):
        seen_on_line = set()
        for rid, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                seen_on_line.add((rid, match[0]))
                found.append((rid, line, "credential", match[0]))
        for match in ASSIGN.finditer(text):
            key = match["key"].lower()
            value = next(v for v in (match["double"], match["single"], match["bare"]) if v is not None)
            if (
                not value
                or len(value) < 4
                or value.lower().startswith(REFERENCES)
                or value.lower() in {"null", "none", "true", "false", "required", "string"}
            ):
                continue
            if match["bare"] and (value.startswith(("{", "[", "*", "&")) or "(" in value):
                continue
            rid = "SEC-02" if "pass" in key else "SEC-04" if "secret" in key else "SEC-03"
            if (rid, value) not in seen_on_line:
                seen_on_line.add((rid, value))
                found.append((rid, line, "credential", value))
    return found


def scrubber(hits):
    literals = sorted(
        {value for records in hits.values() for _, _, _, value in records}, key=len, reverse=True
    )

    def redact(text):
        for pattern in PATTERNS.values():
            text = pattern.sub("[REDACTED]", text)
        for value in literals:
            if value in text:
                text = text.replace(value, "[REDACTED]")
        return text

    return redact


def detect_defaults(data, source, existing):
    """Inspect indirect assignments whose containing key carries the secret's meaning."""
    if not isinstance(data, dict):
        return []
    candidates = []
    variables = data.get("variable", [])
    if isinstance(variables, list):
        for block in variables:
            if isinstance(block, dict):
                candidates.extend(
                    (name, v.get("default"), v.get("__start_line__", 1))
                    for name, v in block.items()
                    if isinstance(v, dict)
                )
    parameters = data.get("Parameters", {})
    if isinstance(parameters, dict):
        for name, definition in parameters.items():
            if isinstance(definition, dict):
                candidates.append((name, definition.get("Default"), None))

    def visit(node):
        if isinstance(node, list):
            for item in node:
                visit(item)
        elif isinstance(node, dict):
            if "Name" in node and "Value" in node:
                candidates.append((node["Name"], node["Value"], None))
            for value in node.values():
                visit(value)

    visit(data)
    hits = []
    seen = {(rid, value) for rid, _, _, value in existing}
    for name, value, origin in candidates:
        if (
            not isinstance(name, str)
            or not isinstance(value, str)
            or not value
            or value.lower().startswith(REFERENCES)
        ):
            continue
        field = re.fullmatch(
            r"(?i)[\w-]*(password|passwd|api[_-]?key|(?:api[_-]?|access[_-]?|auth[_-]?)?token|client[_-]?secret|secret[_-]?(?:access[_-]?)?key)",
            name,
        )
        if not field:
            continue
        match = field[1].lower()
        rid = "SEC-02" if "pass" in match else "SEC-04" if "secret" in match else "SEC-03"
        if (rid, value) not in seen:
            offset = source.find(value)
            line = (
                source.count("\n", 0, offset) + 1
                if offset >= 0 and source.find(value, offset + len(value)) < 0
                else origin
            )
            hits.append((rid, line, "credential", value))
            seen.add((rid, value))
    return hits
