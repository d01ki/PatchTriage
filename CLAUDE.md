# PatchTriage — Claude Code

@AGENTS.md

- 継続トリアージの実装・検証・引き継ぎは /continuous-triage。
- 人のレビューを増やさない。push の前に /code-review で差分を確認し、確かな指摘は直してから渡す。server.py、ingest/、AI への送信内容を変えたら /security-review も行う。
- 引き継ぎは docs/continuous-triage/README.md の末尾に記録する。別の進捗表は作らない。
