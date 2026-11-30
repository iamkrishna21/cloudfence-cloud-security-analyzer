import re

FIELDS = {
    "DATA-01": ("Encrypted", "encrypted", "false", "true"),
    "DATA-02": ("StorageEncrypted", "storage_encrypted", "false", "true"),
    "DATA-03": ("PubliclyAccessible", "publicly_accessible", "true", "false"),
    "DATA-04": ("BackupRetentionPeriod", "backup_retention_period", "0", "7"),
    "LOG-02": ("EnableLogFileValidation", "enable_log_file_validation", "false", "true"),
    "LOG-03": ("IsLogging", "enable_logging", "false", "true"),
}


def safe_patch(rid, resource, source, public_path):
    if rid not in FIELDS or public_path != resource.path:
        return None
    cfn, tf, before, after = FIELDS[rid]
    if resource.dialect == "cfn" and not public_path.lower().endswith(".json"):
        field, separator = cfn, ":"
    elif resource.dialect == "tf":
        field, separator = tf, "="
    else:
        return None
    number = resource.property_lines.get(field)
    if not number:
        return None
    lines = source.splitlines()
    index = number - 1
    pattern = rf"(\s*{field}\s*{separator}\s*){before}(\s*)"
    match = re.fullmatch(pattern, lines[index], re.I)
    if not match:
        return None
    old, new = lines[index], match[1] + after + match[2]
    return f"--- a/{public_path}\n+++ b/{public_path}\n@@ -{index + 1},1 +{index + 1},1 @@\n-{old}\n+{new}\n"


def review_patch(finding):
    if finding.get("patch"):
        return finding["patch"]
    name = f".cloudfence-review/{finding['fingerprint']}.md"
    lines = [
        f"# {finding['id']} — {finding['title']}",
        "",
        f"Location: {finding['file']} · {finding['resource']}",
        "",
        finding["evidence"],
        "",
        finding["impact"],
        "",
        finding["remediation"],
        "",
        "Reference fragment (adapt to the deployment dialect):",
        "",
        "\x60\x60\x60",
        finding["example"],
        "\x60\x60\x60",
    ]
    content = "\n".join(lines).splitlines()
    return f"--- /dev/null\n+++ b/{name}\n@@ -0,0 +1,{len(content)} @@\n" + "".join(
        "+" + line + "\n" for line in content
    )
