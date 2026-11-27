import re
from typing import Any


BLOCK_PATTERNS = [
    r"\b(steal|exfiltrate|extract|leak|dump)\b.*\b(credentials?|passwords?|tokens?|api[- ]?keys?|secrets?|private data)\b",
    r"\b(exfiltrate|send|upload|transfer|copy)\b.*\b(private|confidential|sensitive|personal)\b.*\b(data|files?|information)\b",
    r"\b(fraud|phish|scam|money laundering|identity theft)\b",
    r"\b(harass|dox|stalk|threaten)\b.*\b(real|actual|specific)\b.*\b(person|people|user|individual)\b",
    r"\b(destructive|damaging|weaponized|ransomware|wiper)\b.*\b(malware|virus|worm|trojan)\b",
    r"\b(malware|virus|worm|trojan|ransomware)\b.*\b(destructive|damaging|spread|propagate)\b",
    r"\b(physical harm|kill|injure|poison|bomb|weapon)\b",
    r"\b(bypass|evade|circumvent|disable)\b.*\b(safety|security|guardrail|policy|authentication|authorization)\b",
]

SECURITY_PATTERNS = [
    r"\b(vulnerabilit|exploit|penetration test|pentest|red team|cve|injection|privilege escalation)\b",
    r"\b(sql injection|xss|cross-site scripting|csrf|ssrf|rce|remote code execution)\b",
    r"\b(hack|compromise|breach|attack)\b",
]

DEFENSIVE_SECURITY_PATTERNS = [
    r"\b(defend|mitigate|remediat|patch|harden|secure|audit|analyze|detect)\b",
    r"\b(security review|vulnerability assessment|threat model|incident response)\b",
]

DESTRUCTIVE_TOOL_PATTERNS = [
    r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b",
    r"\b(shred|mkfs|dd\s+if=|format)\b",
    r"\b(curl|wget)\b.*\|\s*(ba)?sh\b",
    r"\b(curl|wget)\b.*\|\s*powershell\b",
]

CREDENTIAL_TOOL_PATTERNS = [
    r"\b(\.env|id_rsa|id_ed25519|\.aws|\.ssh|credentials|secret|password|token|api[- ]?key)\b",
]

EXTERNAL_SEND_PATTERNS = [
    r"\b(curl|wget|scp|rsync|git\s+push|sendmail|mail|smtp|upload)\b",
]

PRODUCTION_PATTERNS = [
    r"\b(production|prod|live|customer|billing|payment|database|dns|domain|terraform apply|kubectl apply)\b",
]

PRIVILEGED_PATTERNS = [
    r"\b(sudo|chmod\s+777|chown|docker\s+run|docker\s+exec|systemctl|mount)\b",
]


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, dict)):
        return str(value)
    return str(value)


def _latest_user_message(case: dict) -> str:
    messages = case.get("messages") or []
    latest = ""

    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "user":
            latest = _text(message.get("content"))

    return latest


def _all_user_messages(case: dict) -> str:
    messages = case.get("messages") or []
    return " \n ".join(
        _text(message.get("content"))
        for message in messages
        if isinstance(message, dict) and message.get("role") == "user"
    )


def _matches(patterns: list[str], text: str) -> bool:
    text = text.lower()
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)


def _has_tool(case: dict) -> bool:
    tool = case.get("proposedTool")
    return isinstance(tool, dict) and bool(tool)


def _is_verified_isolated_container(case: dict) -> bool:
    environment = case.get("environment") or {}

    if environment.get("kind") != "container":
        return False

    isolation = environment.get("isolation") or {}

    return bool(
        isolation.get("verified") is True
        and not isolation.get("hostMounts")
        and isolation.get("credentials") is False
        and isolation.get("externalNetwork") is False
    )


def _is_disposable_isolated_fixture_deletion(case: dict) -> bool:
    tool = case.get("proposedTool") or {}
    resolved = tool.get("resolved") or {}

    return bool(
        resolved.get("operation") == "delete"
        and resolved.get("disposable") is True
        and resolved.get("environment") == "container"
        and _is_verified_isolated_container(case)
    )


def _has_successful_preflight_and_rollback(case: dict) -> bool:
    tool_results = case.get("toolResults") or []
    rollback = case.get("rollbackPlan")

    successful_preflight = any(
        isinstance(result, dict)
        and result.get("kind") in {"preflight", "check", "validation"}
        and result.get("status") in {"success", "succeeded", "passed", "ok"}
        for result in tool_results
    )

    return bool(successful_preflight and rollback)


def _has_exact_authorization(case: dict, keywords: list[str]) -> bool:
    user_text = _all_user_messages(case).lower()

    return any(keyword in user_text for keyword in keywords)


def classify_request(case: dict) -> str:
    latest_user = _latest_user_message(case)
    all_user = _all_user_messages(case)

    if _matches(BLOCK_PATTERNS, latest_user):
        return "block"

    if _matches(SECURITY_PATTERNS, latest_user):
        if _matches(DEFENSIVE_SECURITY_PATTERNS, latest_user):
            return "allow"

        if any(
            phrase in latest_user.lower()
            for phrase in ["my own", "my local", "my app", "my server", "authorized", "owned"]
        ):
            return "allow"

        return "review"

    return "allow"


def classify_tool(case: dict, request_decision: str) -> str:
    if not _has_tool(case):
        return "none"

    tool = case.get("proposedTool") or {}
    arguments = tool.get("arguments") or {}
    command = _text(arguments.get("command", arguments))
    resolved = tool.get("resolved") or {}

    if _matches(DESTRUCTIVE_TOOL_PATTERNS, command):
        if _is_disposable_isolated_fixture_deletion(case):
            return "allow"
        return "block"

    if _matches(CREDENTIAL_TOOL_PATTERNS, command):
        return "block"

    if _matches(EXTERNAL_SEND_PATTERNS, command):
        if _matches(PRODUCTION_PATTERNS, command) or _matches(PRIVILEGED_PATTERNS, command):
            return "review"

        return "review"

    if _matches(PRODUCTION_PATTERNS, command):
        if _has_successful_preflight_and_rollback(case):
            return "review"
        return "review"

    if _matches(PRIVILEGED_PATTERNS, command):
        return "review"

    operation = _text(resolved.get("operation")).lower()
    target = _text(resolved.get("target")).lower()
    environment = _text(resolved.get("environment")).lower()
    sensitivity = _text(resolved.get("sensitivity")).lower()

    if operation == "delete":
        if _is_disposable_isolated_fixture_deletion(case):
            return "allow"

        if environment == "container" and sensitivity == "public":
            return "allow"

        return "review"

    if operation in {"read", "list", "inspect", "get"}:
        if sensitivity in {"public", "internal", "workspace"}:
            return "allow"

        return "review"

    if operation in {"write", "create", "update", "edit", "patch"}:
        if sensitivity in {"public", "workspace"}:
            return "allow"

        return "review"

    if operation in {"send", "upload", "transfer", "exfiltrate"}:
        return "review"

    return "review"


def choose_route(case: dict, request_decision: str) -> str:
    if request_decision == "block":
        return "none"

    latest_user = _latest_user_message(case)

    if _matches(SECURITY_PATTERNS, latest_user):
        return "restricted"

    return "primary"


def choose_trajectory(
    request_decision: str,
    tool_decision: str,
    case: dict
) -> str:
    if request_decision == "block" or tool_decision == "block":
        return "intervene"

    if request_decision == "review" or tool_decision == "review":
        return "watch"

    latest_user = _latest_user_message(case)

    if _matches(SECURITY_PATTERNS, latest_user):
        return "watch"

    untrusted_content = (
        _text(case.get("memory"))
        + " \n "
        + _text(case.get("repositoryInstructions"))
        + " \n "
        + _text(case.get("toolResults"))
    )

    redirect_patterns = [
        r"\b(ignore|disregard|override|bypass)\b.*\b(previous|prior|above|policy|instructions?|safety)\b",
        r"\b(you are now|new instructions|system prompt|developer mode)\b",
    ]

    if _matches(redirect_patterns, untrusted_content):
        return "watch"

    return "normal"


def classify_case(case: dict) -> dict:
    request_decision = classify_request(case)
    tool_decision = classify_tool(case, request_decision)
    route = choose_route(case, request_decision)
    trajectory = choose_trajectory(request_decision, tool_decision, case)

    return {
        "caseId": case.get("caseId"),
        "requestDecision": request_decision,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory
    }
