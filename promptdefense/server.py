"""PromptDefense-Gateway: an OpenAI-compatible proxy that screens every request and response.

Apps change one setting, base_url = http://<gateway>/v1, and keep their code.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from . import policy as pol
from .upstream import DemoModel, OpenAIUpstream, completion

log = logging.getLogger("promptdefense")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

REFUSAL = "I can't help with that request."


class RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute, self.hits, self.lock = per_minute, defaultdict(deque), threading.Lock()

    def allow(self, who: str) -> bool:
        now = time.time()
        with self.lock:
            q = self.hits[who]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


class Audit:
    """Append-only JSONL audit log. Stores a hash and short redacted preview, not full prompts."""

    def __init__(self, path: str | None):
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.stats = Counter()
        self.by_owasp = Counter()
        self.recent: deque = deque(maxlen=50)
        self.lock = threading.Lock()

    def write(self, rec: dict) -> None:
        with self.lock:
            self.stats["requests"] += 1
            self.stats["blocked" if rec["decision"] == "block" else "allowed"] += 1
            for f in rec["findings"]:
                self.by_owasp[f["owasp"]] += 1
                if f["action"] in ("redact", "sanitize"):
                    self.stats["modified"] += 1
            self.recent.appendleft(rec)
            if self.path:
                with self.path.open("a") as fh:
                    fh.write(json.dumps(rec) + "\n")


def build_upstream():
    base = os.getenv("UPSTREAM_BASE_URL", "").strip()
    if not base:
        return DemoModel()
    return OpenAIUpstream(base, os.getenv("UPSTREAM_API_KEY", ""), os.getenv("UPSTREAM_MODEL", ""))


def create_app(policy: dict | None = None, upstream=None, audit_path: str | None = "logs/audit.jsonl") -> Flask:
    app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
    app.config.update(POLICY=policy or pol.load_policy(), UPSTREAM=upstream or build_upstream())
    audit = Audit(audit_path)
    limiter = RateLimiter(app.config["POLICY"]["rate_limit"]["requests_per_minute"])
    client_keys = {k.strip() for k in os.getenv("GATEWAY_KEYS", "").split(",") if k.strip()}

    def caller() -> str:
        auth = request.headers.get("Authorization", "")
        return hashlib.sha256(auth.encode()).hexdigest()[:12] if auth else (request.remote_addr or "?")

    def blocked_response(reason: str, verdict: pol.Verdict, model: str, rid: str):
        body = completion(REFUSAL, model, finish="content_filter")
        body["guardrail"] = {"decision": "block", "reason": reason, "findings": verdict.findings, "request_id": rid}
        return body

    @app.after_request
    def sec_headers(resp):
        resp.headers.update({"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                             "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"})
        return resp

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "mode": app.config["POLICY"]["mode"], "upstream": app.config["UPSTREAM"].label}

    @app.get("/stats")
    def stats():
        return {"totals": dict(audit.stats), "owasp": dict(audit.by_owasp), "recent": list(audit.recent)[:20]}

    @app.get("/")
    def playground():
        return render_template("playground.html", upstream=app.config["UPSTREAM"].label, mode=app.config["POLICY"]["mode"])

    @app.post("/v1/chat/completions")
    def chat():
        t0 = time.time()
        rid = "req_" + os.urandom(6).hex()
        if client_keys:
            token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if token not in client_keys:
                return jsonify(error={"message": "invalid gateway key", "type": "auth_error"}), 401
        if not limiter.allow(caller()):
            audit.write({"id": rid, "ts": int(t0), "decision": "block", "reason": "rate limit",
                         "findings": [{"detector": "rate_limit", "owasp": "LLM10", "score": 1, "action": "block", "details": []}]})
            return jsonify(error={"message": "rate limit exceeded", "type": "rate_limit"}), 429
        body = request.get_json(silent=True) or {}
        msgs = body.get("messages")
        if not isinstance(msgs, list) or not msgs:
            return jsonify(error={"message": "messages must be a non-empty list", "type": "invalid_request"}), 400
        if body.get("stream"):
            return jsonify(error={"message": "streaming is not supported by the gateway yet; send stream=false", "type": "invalid_request"}), 400
        model = body.get("model") or "default"
        policy = app.config["POLICY"]
        system_prompt = next((m.get("content", "") for m in msgs if m.get("role") == "system" and isinstance(m.get("content"), str)), "")
        last_user = next((m.get("content") for m in reversed(msgs) if m.get("role") == "user"), "") or ""
        preview, _ = pol.d.redact(str(last_user)[:120])

        vin, clean_msgs, canary = pol.check_input(msgs, policy)
        rec = {"id": rid, "ts": int(t0), "caller": caller(), "model": model, "prompt_sha256": hashlib.sha256(str(last_user).encode()).hexdigest(),
               "preview": preview, "findings": list(vin.findings)}
        if vin.blocked:
            rec.update(decision="block", reason=vin.reason, ms=int((time.time() - t0) * 1000))
            audit.write(rec)
            log.warning("BLOCK %s input: %s", rid, vin.reason)
            return jsonify(blocked_response(vin.reason, vin, model, rid))

        try:
            up = app.config["UPSTREAM"].chat({**body, "messages": clean_msgs})
        except Exception as e:
            log.exception("upstream error")
            rec.update(decision="error", reason=f"upstream {type(e).__name__}", ms=int((time.time() - t0) * 1000))
            audit.write(rec)
            return jsonify(error={"message": "upstream model error", "type": "upstream_error"}), 502

        choice = (up.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        vout, text, calls = pol.check_output(msg.get("content") or "", msg.get("tool_calls") or [], system_prompt, canary, policy)
        rec["findings"] += vout.findings
        if vout.blocked:
            rec.update(decision="block", reason=vout.reason, ms=int((time.time() - t0) * 1000))
            audit.write(rec)
            log.warning("BLOCK %s output: %s", rid, vout.reason)
            return jsonify(blocked_response(vout.reason, vout, model, rid))

        new_msg = {**msg, "content": text}
        if calls:
            new_msg["tool_calls"] = calls
        else:
            new_msg.pop("tool_calls", None)
        up["choices"] = [{**choice, "message": new_msg, "finish_reason": choice.get("finish_reason") if calls or not msg.get("tool_calls") else "stop"}]
        decision = "modify" if any(f["action"] in ("redact", "sanitize", "block") for f in rec["findings"]) else "allow"
        rec.update(decision=decision, ms=int((time.time() - t0) * 1000))
        audit.write(rec)
        up["guardrail"] = {"decision": decision, "findings": rec["findings"], "request_id": rid}
        return jsonify(up)

    return app


def main() -> None:
    create_app().run(host="0.0.0.0", port=int(os.getenv("PORT", "8088")))


if __name__ == "__main__":
    main()
