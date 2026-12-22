# Three-Agent Dark Factory Builds Exposure in Four Stages

Planner, Builder and Checker seats in BAND (Antigravity ACP, gemini-4-neon) built the Exposure service through four gated stages. Each stage was dispatched only after the previous stage was accepted, with prior stages zero diff.

## Results (2026-12-20 Asia/Taipei)

- Stage 1 accepted 15:43, commit cf49625, Builder 13/13 tests, Checker 14/14 plus forced-kill
- Stage 2 accepted 16:12, commit 6b5a042, Builder 15/15, Checker 9/9
- Stage 3 accepted before 16:44, commit cbcdd1a, Builder 12/12, Checker 7/7
- Stage 4 Checker PASS 17:14, commit ef1030a, Builder 13/13, Checker 9/9, quarter loss 4810 vs 9530 starting policy

## Layout

- FACTORY.md factory design, mandates/ generic seat mandates
- room.json BAND room export, usage.json harness usage output
- stage-1/ to stage-4/ service per stage, each with Dockerfile and RUN.md, zero external dependencies
- verification/ Checker verdict, probes, isolated run record

Seats ran on Antigravity ACP, a harness other than Claude Code or Codex, so seat model and usage details are reported in FACTORY.md per the participant guide.


Demo video: https://youtu.be/OYEwe90sBAk
