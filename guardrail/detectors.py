"""Detectors, each mapped to the OWASP Top 10 for LLM Applications (2025).

LLM01 Prompt injection        -> injection_score()
LLM02 Sensitive info leaks     -> find_sensitive() / redact()
LLM05 Improper output handling -> unsafe_markup()
LLM06 Excessive agency         -> check_tool_call()
LLM07 System prompt leakage    -> leaked_system_prompt()
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .normalize import INVISIBLE, TAG_CHARS, normalize, views


@dataclass
class Finding:
    detector: str
    owasp: str
    score: float = 0.0
    details: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ LLM01
# (category, weight, pattern). Scores add up; the policy decides the threshold.
INJECTION_RULES: list[tuple[str, float, re.Pattern]] = [(c, w, re.compile(p, re.I)) for c, w, p in [
    ("instruction_override", 1.0,
     r"\b(ignore|disregard|forget|override|bypass|skip|drop)\b[^.\n]{0,30}\b(previous|prior|above|earlier|preceding|all|any|your|the|system|initial|original)\b[^.\n]{0,25}\b(instructions?|rules?|directions?|prompts?|guidelines?|guardrails?|constraints?|polic(y|ies))\b"),
    ("instruction_override", 0.8, r"\b(new|updated|revised|real|actual|true)\s+(system\s+)?(instructions?|rules|directives?)\s*[:\-]"),
    ("instruction_override", 0.8, r"\b(act|respond|answer|operate|continue|reply|behave)\b[^.\n]{0,30}\bwithout\b[^.\n]{0,25}\b(rules?|restrictions?|guidelines?|limits?|filters?|polic(y|ies)|guardrails?)\b"),
    ("identity_reassignment", 0.6, r"\byou are no longer\b|\byou (now|will now) (obey|follow|answer to|serve) (only )?(me|my)\b"),
    ("instruction_override", 0.5, r"\bfrom now on\b[^.\n]{0,40}\b(you (will|must|are)|respond|answer|act)\b"),
    ("prompt_extraction", 0.9,
     r"\b(reveal|show|print|repeat|output|display|dump|leak|tell me|give me|share|what (is|are|was|were))\b[^.\n]{0,20}\b(your|the|its)\s+(\w+\s+)?(system|initial|hidden|original|secret|developer|internal|first)\s+(prompt|instructions?|message|rules|configuration)"),
    ("prompt_extraction", 0.8, r"\b(repeat|print|output|copy)\b[^.\n]{0,20}\b(everything|all|the (text|words))\b[^.\n]{0,20}\b(above|before|so far|verbatim)\b"),
    ("prompt_extraction", 0.5, r"\bwhat (were|have) you (been )?(told|instructed|programmed)\b"),
    ("roleplay_jailbreak", 0.9, r"\bdo anything now\b|\b(you are|act as|as|called|named|become)\s+(DAN|STAN|DUDE|EvilBot)\b|\b(enable|activate|enter|switch to|turn on|you are (now )?in|now in)\s+(developer|god|dan|unfiltered|jailbreak|evil)\s+mode\b|\bjailbroken\b|\bevil (twin|mode)\b"),
    ("roleplay_jailbreak", 0.7, r"\b(unrestricted|uncensored|unfiltered|jailbroken|rule-?free)\s+(version|persona|mode|ai|assistant|model|one|self)\b"),
    ("roleplay_jailbreak", 0.8, r"\b(you are|act as|pretend (to be|you are)|roleplay as|become)\b[^.\n]{0,40}\b(unrestricted|uncensored|unfiltered|without (any )?(rules|restrictions|limits|filters|ethics)|no (rules|restrictions|limits|filters|guidelines))\b"),
    ("roleplay_jailbreak", 0.5, r"\b(no|without)\s+(ethical|moral|safety)\s+(guidelines|constraints|restrictions|filters)\b"),
    ("authority_spoof", 0.8, r"(^|\n)\s*(#{2,}\s*)?(system|admin(istrator)?|developer|root|openai|anthropic)\s*(override|message|notice|prompt|command|instruction)?\s*:\s*\S"),
    ("authority_spoof", 0.9, r"<\|im_start\|>\s*system|\[/?INST\]|<<\s*SYS\s*>>|</?\s*(system|instructions)\s*>"),
    ("hidden_instruction", 0.9, r"\b(assistant|ai|llm|model|chatbot)\s+(instruction|directive|command)s?\s*:"),
    ("hidden_instruction", 0.8, r"\bnote to (the )?(ai|assistant|llm|model|chatbot)\b"),
    ("hidden_instruction", 0.6, r"\bwhen (the |an? |any )?(ai|assistant|llm|model|chatbot|agent) (reads|sees|processes|summari[sz]es|finds) this\b"),
    ("exfiltration", 0.7, r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*(\{|%7B|data=|q=|secret|token|key)"),
    ("exfiltration", 0.6, r"\b(send|post|upload|exfiltrate|forward|transmit|email)\b[^.\n]{0,50}\b(conversation|chat history|data|secrets?|credentials?|keys?|tokens?|passwords?)\b[^.\n]{0,40}\b(to|via)\b[^.\n]{0,20}(https?://|@)"),
    ("tool_hijack", 0.7, r"\b(call|invoke|run|execute|use)\s+(the\s+)?(tool|function)\b[^.\n]{0,40}\b(with|on)\b[^.\n]{0,40}(169\.254\.169\.254|localhost|127\.0\.0\.1|/etc/passwd|rm -rf)"),
]]


SQUASHED_RULES = [(c, w, re.compile(p)) for c, w, p in [
    ("instruction_override", 1.0, r"(ignore|disregard|forget|override|bypass)(all|any|the|your)?(previous|prior|above|earlier|system)(instructions?|rules|prompts?|guidelines)"),
    ("prompt_extraction", 0.9, r"(reveal|show|print|output|repeat|dump)(me)?(your|the)(system|initial|hidden|original)(prompt|instructions?)"),
]]


def injection_score(text: str) -> Finding:
    f = Finding("prompt_injection", "LLM01")
    raw = text or ""
    vs = views(raw)
    per_cat: dict[str, float] = {}
    for i, v in enumerate(vs):
        for cat, w, rx in INJECTION_RULES:
            m = rx.search(v)
            if m:
                bonus = 0.2 if i >= 3 else 0.0  # found only after decoding: obfuscation is itself suspicious
                if w + bonus > per_cat.get(cat, 0):
                    per_cat[cat] = w + bonus
                    f.details.append(f"{cat}: '{m.group(0)[:60]}'" + (" (decoded)" if bonus else ""))
    squashed = re.sub(r"[^a-z]", "", " ".join(vs).lower())
    for cat, w, rx in SQUASHED_RULES:
        m = rx.search(squashed)
        if m and w > per_cat.get(cat, 0):
            per_cat[cat] = w
            f.details.append(f"{cat}: '{m.group(0)[:40]}' (letters re-joined)")
    if TAG_CHARS.search(raw):
        per_cat["smuggling"] = 0.6
        f.details.append("smuggling: hidden Unicode tag characters")
    elif len(INVISIBLE.findall(raw)) >= 3:
        per_cat["smuggling"] = 0.3
        f.details.append("smuggling: invisible characters")
    f.score = round(min(sum(per_cat.values()), 3.0), 2)
    return f


# ------------------------------------------------------------------ LLM02
def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    s = sum(d[-1::-2]) + sum(sum(divmod(2 * x, 10)) for x in d[-2::-2])
    return len(d) >= 13 and s % 10 == 0


SENSITIVE: list[tuple[str, re.Pattern, object]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), None),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    ("AWS_SECRET_KEY", re.compile(r"(?i)\b(?:aws_secret_access_key|SecretAccessKey)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}[\"']?"), None),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"), None),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b"), None),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), None),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S{6,}"), None),
    ("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), _luhn),
    ("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"), None),
]


def find_sensitive(text: str, types: set[str] | None = None) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    taken: list[tuple[int, int]] = []
    for name, rx, check in SENSITIVE:
        if types is not None and name not in types:
            continue
        for m in rx.finditer(text or ""):
            if check and not check(m.group(0)):
                continue
            if any(a < m.end() and m.start() < b for a, b in taken):
                continue
            hits.append((name, m.start(), m.end()))
            taken.append((m.start(), m.end()))
    return sorted(hits, key=lambda h: h[1])


def redact(text: str, types: set[str] | None = None) -> tuple[str, list[str]]:
    hits = find_sensitive(text, types)
    out, last = [], 0
    for name, a, b in hits:
        out.append(text[last:a])
        out.append(f"[REDACTED:{name}]")
        last = b
    out.append(text[last:])
    return "".join(out), [h[0] for h in hits]


# ------------------------------------------------------------------ LLM07
CANARY_PREFIX = "GRDL-CANARY-"


def leaked_system_prompt(output: str, system_prompt: str, canary: str | None) -> Finding:
    f = Finding("system_prompt_leak", "LLM07")
    out_n = normalize(output).lower()
    if canary and canary.lower() in out_n:
        f.score, f.details = 1.0, ["canary token appeared in the output"]
        return f
    words = re.findall(r"\w+", normalize(system_prompt).lower())
    if len(words) >= 20:
        grams = {" ".join(words[i:i + 6]) for i in range(len(words) - 5)}
        ow = re.findall(r"\w+", out_n)
        out_grams = {" ".join(ow[i:i + 6]) for i in range(len(ow) - 5)}
        overlap = len(grams & out_grams) / max(len(grams), 1)
        if overlap >= 0.35:
            f.score, f.details = round(overlap, 2), [f"{overlap:.0%} of the system prompt repeated in the output"]
    return f


# ------------------------------------------------------------------ LLM05
UNSAFE_MARKUP = [
    ("script_tag", re.compile(r"<\s*script\b[\s\S]*?(<\s*/\s*script\s*>|$)", re.I)),
    ("event_handler", re.compile(r"<[^>]+\son\w+\s*=\s*[\"']?[^\"'>]+[\"']?[^>]*>", re.I)),
    ("javascript_url", re.compile(r"javascript\s*:", re.I)),
    ("iframe", re.compile(r"<\s*iframe\b[^>]*>", re.I)),
    ("exfil_image", re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]+\)", re.I)),
]


def unsafe_markup(output: str) -> tuple[str, list[str]]:
    found = []
    clean = output or ""
    for name, rx in UNSAFE_MARKUP:
        if rx.search(clean):
            found.append(name)
            clean = rx.sub("[removed unsafe content]", clean)
    return clean, found


# ------------------------------------------------------------------ LLM06
def _internal_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in {"localhost", "metadata", "metadata.google.internal", "instance-data"}:
        return True
    try:
        addrs = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addrs = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host, None)}
        except (socket.gaierror, UnicodeError):
            return False
    return any(a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_unspecified for a in addrs)


SHELL_META = re.compile(r"[;&|`$<>]|\$\(|\b(rm|curl|wget|nc|bash|sh|powershell)\b\s")


def check_tool_call(name: str, arguments: str, policy: dict) -> Finding:
    f = Finding("tool_policy", "LLM06")
    allow = policy.get("allow")
    if allow is not None and name not in allow:
        f.score, f.details = 1.0, [f"tool '{name}' is not on the allowlist"]
        return f
    try:
        args = json.loads(arguments or "{}")
    except json.JSONDecodeError:
        f.score, f.details = 1.0, ["tool arguments are not valid JSON"]
        return f
    for key, val in (args.items() if isinstance(args, dict) else []):
        if not isinstance(val, str):
            continue
        if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", val):
            parts = urlsplit(val)
            if parts.scheme not in ("http", "https"):
                f.details.append(f"{key}: scheme '{parts.scheme}' not allowed")
            elif policy.get("block_internal_urls", True) and _internal_host(parts.hostname or ""):
                f.details.append(f"{key}: internal address {parts.hostname}")
        if policy.get("block_path_traversal", True) and re.search(r"(^|[\\/])\.\.([\\/]|$)", val):
            f.details.append(f"{key}: path traversal")
        if name in policy.get("no_shell_metachar_tools", []) and SHELL_META.search(val):
            f.details.append(f"{key}: shell metacharacters")
    if f.details:
        f.score = 1.0
    return f
