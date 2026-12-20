#!/usr/bin/env python3
"""Dark Factory 交件包靜態驗證：預設查骨架，--strict 時缺真證據與 stage-1 一律 FAIL，不得交件"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STRICT = "--strict" in sys.argv[1:]
fails, warns, passes = [], [], []

def ok(name, cond, warn=False):
    (passes if cond else (warns if warn else fails)).append(name)

required = ["README.md", "FACTORY.md", "STATUS.md", "ASSEMBLY.md",
            "mandates/planner.md", "mandates/builder.md", "mandates/checker.md",
            "room.json", "usage.json", "darkfactory-deck.md",
            "darkfactory-deck.pdf", "youtube-script.md", "submission-checklist.md"]
for rel in required:
    ok(f"存在 {rel}", (ROOT / rel).is_file())

for rel in ["room.json", "usage.json"]:
    try:
        data = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        ok(f"{rel} JSON 合法", True)
        ok(f"{rel} 仍為佔位（交件前須換真檔）",
           data.get("_status") != "placeholder_incomplete", warn=not STRICT)
    except Exception as e:
        ok(f"{rel} JSON 合法（{e}）", False)

for role in ["planner", "builder", "checker"]:
    text = (ROOT / f"mandates/{role}.md").read_text(encoding="utf-8")
    ok(f"mandate {role} 載明 harness/model/effort",
       all(k in text for k in ["Antigravity ACP", "gemini-4-neon", "Effort"]))
    ok(f"mandate {role} 無題目專屬詞彙",
       not re.search(r"Exposure|stage-[1-4]|Dockerfile", text))

deck = (ROOT / "darkfactory-deck.md").read_text(encoding="utf-8")
title = re.search(r"## 標題.*?\n\n(.+)", deck)
summary = re.search(r"## 摘要.*?\n\n(.+)", deck)
ok("標題不超過 80 字元", bool(title) and len(title.group(1).strip()) <= 80)
ok("摘要不超過 280 字元", bool(summary) and len(summary.group(1).strip()) <= 280)
ok("四軸齊全", all(k in deck for k in ["Factory", "Exposure", "Teamwork", "App"]))

pdf = ROOT / "darkfactory-deck.pdf"
ok("PDF 檔頭正確", pdf.read_bytes()[:5] == b"%PDF-")
ok("PDF 不超過 50 MB", pdf.stat().st_size <= 50 * 1024 * 1024)

ok("stage-1/ 產出存在（官方必備）", (ROOT / "stage-1").is_dir(), warn=not STRICT)
if (ROOT / "stage-1").is_dir():
    ok("stage-1/RUN.md 存在", (ROOT / "stage-1/RUN.md").is_file(), warn=not STRICT)
for stage in ["stage-2", "stage-3", "stage-4"]:
    ok(f"{stage}/ 產出存在（選填）", (ROOT / stage).is_dir(), warn=True)

if STRICT:
    try:
        room = json.loads((ROOT / "room.json").read_text(encoding="utf-8"))
        senders = {m.get("senderName") for m in room.get("messages", [])}
        ok("strict room.json 為 BAND full export 且三 seat 齊全",
           room.get("scope") == "full" and len(room.get("messages", [])) > 100
           and {"Planner", "Builder", "Checker"} <= senders)
    except Exception:
        ok("strict room.json 為 BAND full export 且三 seat 齊全", False)
    try:
        usage = json.loads((ROOT / "usage.json").read_text(encoding="utf-8"))
        ok("strict usage.json 為 harness usage 格式",
           "workspace" in usage and "sessions" in usage and isinstance(usage.get("models"), dict))
    except Exception:
        ok("strict usage.json 為 harness usage 格式", False)
    checklist = (ROOT / "submission-checklist.md").read_text(encoding="utf-8")
    ok("strict 交件清單無未勾項", "- [ ]" not in checklist)
    ok("strict verification/harness-check.txt 存在", (ROOT / "verification/harness-check.txt").is_file())
    ok("strict verification/isolated-run.txt 存在", (ROOT / "verification/isolated-run.txt").is_file())

secret = re.compile(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
hits = []
for p in ROOT.rglob("*"):
    if p.is_file() and p.suffix in {".md", ".json", ".html", ".py", ".txt"}:
        if secret.search(p.read_text(encoding="utf-8", errors="ignore")):
            hits.append(str(p.relative_to(ROOT)))
ok(f"無疑似 credential（命中 {hits}）", not hits)

full_stop = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.md")
             if "。" in p.read_text(encoding="utf-8")]
ok(f"Markdown 無中文句號（命中 {full_stop}）", not full_stop)

for label, items in [("PASS", passes), ("WARN", warns), ("FAIL", fails)]:
    for item in items:
        print(f"{label} {item}")
print(f"合計 PASS {len(passes)} WARN {len(warns)} FAIL {len(fails)}")
sys.exit(1 if fails else 0)
