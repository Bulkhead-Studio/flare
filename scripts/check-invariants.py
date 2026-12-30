#!/usr/bin/env python3
"""Deterministic domain & agent-os invariants for Bulkhead-Studio/flare (with --self-test)."""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import sys
import tempfile


def check_repo(root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    # 1. Terse AGENTS.md (<= 40 lines) + CLAUDE.md pointer (@AGENTS.md)
    agents_md = root / "AGENTS.md"
    if not agents_md.is_file():
        errors.append("R01_AGENTS_MD: missing AGENTS.md")
    else:
        lines = agents_md.read_text(encoding="utf-8").splitlines()
        if len(lines) > 40:
            errors.append(f"R01_AGENTS_MD: AGENTS.md has {len(lines)} lines (max 40)")
        if "BPINP" not in "\n".join(lines):
            errors.append("R01_AGENTS_MD: AGENTS.md missing BPINP methodology line")

    claude_md = root / "CLAUDE.md"
    if not claude_md.is_file() or claude_md.read_text(encoding="utf-8").strip() != "@AGENTS.md":
        errors.append("R02_CLAUDE_MD: CLAUDE.md must contain exactly '@AGENTS.md'")

    # 2. Strict TypeScript dead-code flags in tsconfig.json
    tsconfig_path = root / "tsconfig.json"
    if not tsconfig_path.is_file():
        errors.append("R03_TSCONFIG: missing tsconfig.json")
    else:
        ts = json.loads(tsconfig_path.read_text(encoding="utf-8")).get("compilerOptions", {})
        for flag in ("strict", "noUnusedLocals", "noUnusedParameters"):
            if ts.get(flag) is not True:
                errors.append(f"R03_TSCONFIG: compilerOptions.{flag} must be true")

    # 3. Secret/local files must be gitignored (wrangler.jsonc, .env*, .private-patterns)
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        errors.append("R04_GITIGNORE: missing .gitignore")
    else:
        ignored = set(gitignore.read_text(encoding="utf-8").splitlines())
        for req in ("wrangler.jsonc", ".env", ".env.*", ".private-patterns"):
            if req not in ignored:
                errors.append(f"R04_GITIGNORE: .gitignore must ignore {req}")

    wrangler_ex = root / "wrangler.example.jsonc"
    if not wrangler_ex.is_file():
        errors.append("R05_WRANGLER_EX: missing wrangler.example.jsonc")
    else:
        wtext = wrangler_ex.read_text(encoding="utf-8")
        if "global_fetch_strictly_public" not in wtext:
            errors.append("R05_WRANGLER_EX: wrangler.example.jsonc must enable global_fetch_strictly_public")
        if '"preview_urls": false' not in wtext:
            errors.append("R05_WRANGLER_EX: wrangler.example.jsonc must disable preview_urls")
        if re.search(r'"id"\s*:\s*"[0-9a-f]{32}"', wtext):
            errors.append("R05_WRANGLER_EX: wrangler.example.jsonc must use placeholder KV IDs")

    # 4. Constant-time emit token auth in src/google-handler.ts
    handler = root / "src" / "google-handler.ts"
    if not handler.is_file():
        errors.append("R06_EMIT_AUTH: missing src/google-handler.ts")
    else:
        htext = handler.read_text(encoding="utf-8")
        if "timingSafeEqualString" not in htext:
            errors.append("R06_EMIT_AUTH: /emit must use timingSafeEqualString for Bearer comparison")

    # 5. Scoped reply boundary + dual-dialect capabilities in src/protocol.ts
    proto = root / "src" / "protocol.ts"
    if not proto.is_file():
        errors.append("R07_SCOPED_REPLY: missing src/protocol.ts")
    else:
        ptext = proto.read_text(encoding="utf-8")
        if "destructiveHint: true" in ptext:
            errors.append("R07_SCOPED_REPLY: /mcp tools must never carry destructiveHint: true")
        if '"io.modelcontextprotocol/events"' not in ptext or "events: { listChanged: false }" not in ptext:
            errors.append("R07_SCOPED_REPLY: must advertise both SEP-3415 and top-level ChatGPT events capability")
        # Ensure only the 4 approved tool names exist in TOOLS / listTools
        declared_tools = set(re.findall(r'name:\s*"(flare_[a-z_]+)"', ptext))
        unexpected = declared_tools - {"flare_recent", "flare_status", "flare_reply", "flare_request"}
        if unexpected:
            errors.append(f"R07_SCOPED_REPLY: unexpected MCP tools declared: {sorted(unexpected)}")

    # 6. Secret-pattern hygiene across tracked files (whsec_, Google OAuth client secrets, EMIT_TOKEN hex)
    secret_patterns = [
        ("whsec-secret", re.compile(r"whsec_[A-Za-z0-9+/]{24,}={0,2}")),
        ("google-client-secret", re.compile(r"GOCSPX-[A-Za-z0-9_-]{12,}")),
        ("emit-token-hex", re.compile(r"EMIT_TOKEN\s*=\s*[0-9a-fA-F]{32,}")),
    ]
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith((".git/", "node_modules/", ".wrangler/")) or rel in (
            "wrangler.jsonc",
            ".private-patterns",
            "scripts/check-invariants.py",
        ):
            continue
        try:
            txt = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for rule_name, pat in secret_patterns:
            if pat.search(txt):
                errors.append(f"R08_SECRET_SCAN: {rule_name} matched in {rel}")

    # 7. Cloudflare Workers fetch safety: never use redirect:"error" or unbound `?? fetch`
    if proto.is_file():
        ptext = proto.read_text(encoding="utf-8")
        if re.search(r'redirect\s*:\s*["\']error["\']', ptext):
            errors.append('R09_WORKERD_FETCH: redirect:"error" throws in Cloudflare workerd; use redirect:"manual" + 3xx check')
        if re.search(r"\?\?\s*fetch\b", ptext):
            errors.append("R09_WORKERD_FETCH: unbound `?? fetch` throws Illegal invocation in workerd; wrap as `(i, init) => fetch(i, init)`")

    return errors


def self_test(real_root: pathlib.Path) -> int:
    mutations: list[tuple[str, str, callable]] = [
        ("R01_AGENTS_MD", "41-line AGENTS.md", lambda r: (r / "AGENTS.md").write_text("x\n" * 41)),
        ("R02_CLAUDE_MD", "broken CLAUDE.md", lambda r: (r / "CLAUDE.md").write_text("wrong\n")),
        (
            "R03_TSCONFIG",
            "disabled noUnusedLocals",
            lambda r: (r / "tsconfig.json").write_text(
                json.dumps({"compilerOptions": {"strict": True, "noUnusedLocals": False, "noUnusedParameters": True}})
            ),
        ),
        ("R04_GITIGNORE", "missing .private-patterns ignore", lambda r: (r / ".gitignore").write_text("node_modules/\n")),
        (
            "R05_WRANGLER_EX",
            "dropped preview_urls:false",
            lambda r: (r / "wrangler.example.jsonc").write_text('{"compatibility_flags":["global_fetch_strictly_public"]}'),
        ),
        (
            "R06_EMIT_AUTH",
            "non-constant-time emit check",
            lambda r: (r / "src" / "google-handler.ts").write_text("if (provided === expected) {}"),
        ),
        (
            "R07_SCOPED_REPLY",
            "destructive tool added",
            lambda r: (r / "src" / "protocol.ts").write_text("destructiveHint: true"),
        ),
        (
            "R08_SECRET_SCAN",
            "leaked Google client secret in README",
            lambda r: (r / "README.md").write_text("GOCSPX-syntheticTestSecret123456\n"),
        ),
        (
            "R09_WORKERD_FETCH",
            'redirect:"error" in protocol.ts',
            lambda r: (r / "src" / "protocol.ts").write_text(
                (r / "src" / "protocol.ts").read_text() + '\n// bad: { redirect: "error" }\n'
            ),
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="flare-invariants-test-") as tmp:
        base = pathlib.Path(tmp) / "repo"
        shutil.copytree(
            real_root,
            base,
            ignore=shutil.ignore_patterns(".git", "node_modules", ".wrangler", "wrangler.jsonc", ".private-patterns"),
        )
        baseline = check_repo(base)
        if baseline:
            print(f"self-test FAILED: clean repo copy had violations: {baseline}", file=sys.stderr)
            return 1

        for expected_rule, desc, mutate in mutations:
            case_dir = pathlib.Path(tmp) / expected_rule
            shutil.copytree(base, case_dir)
            mutate(case_dir)
            hits = check_repo(case_dir)
            if not any(h.startswith(expected_rule) for h in hits):
                print(
                    f"self-test FAILED: mutation '{desc}' was NOT caught by {expected_rule} (got: {hits})",
                    file=sys.stderr,
                )
                return 1

    print(f"check-invariants --self-test: OK ({len(mutations)} negative controls caught)")
    return 0


def main(argv: list[str]) -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    if "--self-test" in argv:
        return self_test(root)
    errors = check_repo(root)
    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print("check-invariants: OK (9 rules checked, 0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
