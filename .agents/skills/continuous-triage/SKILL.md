---
name: continuous-triage
description: Implement, test, review or resume PatchTriage continuous intelligence, asset matching, AI evidence and deterministic SSVC work. 継続トリアージの実装・検証・引き継ぎに使用。
---

# 継続トリアージの作業手順

1. リポジトリ直下の AGENTS.md と docs/continuous-triage/README.md を読み、依頼範囲、現在のブランチ、未コミット差分、最後に検証済みの段階を照合する。レビューのみの場合は変更しない。
2. P0–P6 は実装済み。以後は変更する領域の受入条件をテストにしてから最小の変更を加える。既存機能を再利用する。期待値は AI で生成しない。
3. 変更ごとに対象テスト、区切りごとに scripts/check.sh を実行する（並列。1分程度）。
4. 変更領域に応じて下記の境界を確認する。
   - 同期：前日分 KEV、旧 CVE の追加、重複、再起動、ページ途中失敗。失敗しても前回成功版とカーソルを保持。
   - 照合：同一製品の影響版と修正版を別資産に配置。該当資産だけ再評価。WAF の存在だけで到達不能としない。
   - 基準：policy.py と docs/GUIDE.md の表と tests/test_policy.py を一緒に変える。未確認の条件で着目順を下げない。
   - AI：無効時、両社モック、原文にない引用、公開 CVSS との矛盾、偽の根拠、指示を含む投稿、予算切れ。未確認候補が決定入力に混入しないことを検証。
   - 判定：KEV の Active を保持。保存した確定入力から AI 呼出しなしで同一の4区分と経路を再現。区分不変でも根拠差分を保持。
   - GUI：ログイン不要、SBOM なし、未同期・部分取得・正常な0件の表示を確認。
5. git diff --check と git status -sb で変更範囲を点検。設計書の末尾に「段階 | 担当 | 変更ファイル・検証コマンド・結果・未検証理由 | 次の一手」を記録する。既存の失敗と新しい失敗を区別する。
