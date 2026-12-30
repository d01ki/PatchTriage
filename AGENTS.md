# PatchTriage — 共通の作業規約（Codex / Claude Code）

## 始める前
- git status -sb と git log -3 --oneline を確認し、利用者や別エージェントの変更を保持する。作業ブランチは main から切る（指定があればそれに従う）。
- 継続監視・エージェント・判定に触れるときは docs/continuous-triage/README.md（設計と末尾の引き継ぎログ）と .agents/skills/continuous-triage/SKILL.md を読む。設計のみの依頼で実装しない。

## どこに何があるか
|変更したいもの|ファイル（src/patchtriage/）|
|---|---|
|SSVC の決定木と入力の推定|ssvc.py（表は変更禁止。ハッシュで固定）|
|トリアージ基準（脆弱性クラス、着目順）|policy.py。変えたら VERSION と docs/GUIDE.md の表も更新|
|収集の間隔・差分・進捗|feeds.py、monitor.py|
|資産との照合、再評価、分析者の確認|watch.py、review.py|
|保存済み SBOM の定期照合（既定オフ、追加のみ）|recheck.py、webapp/continuous.py|
|AI エージェント|research.py（監視）、triage/engine.py と triage/providers.py（説明）|
|ローカル画面|webapp/ の *.js、dashboard.css、continuous.py。公開版は page.py|
|配信と入力の防御|webapp/server.py、docs/SECURITY.md|

## 維持する仕様
- 最終判定は既存の SSVC Deployer のみ。同じ確定入力と決定木版なら判定・経路は同一。AI は根拠付き候補だけを提示し、未確認の推定を採用しない。policy.py は同じ区分内の順序だけを決める。Needs Review は独立フラグ。BOD 評価は分離する。
- ログイン画面なし、ローカル限定。SBOM・AI キーなしでも収集結果を閲覧可能にする。既存 CLI、GUI、オフラインデモ、レポートを維持する。
- 生 SBOM、内部名、秘密値を外部 AI やログに送らない。送信内容は許可リストで決める。外部記事や投稿は信頼しないデータとして扱う。テストには固定データとモックを使う。
- 画面の文言は英語。未取得・失敗・0件を区別する。CDN とダミーデータを使わない。

## 終える前
1. scripts/check.sh がすべて OK になるまで直す。Dockerfile、Compose、依存関係を変えたら docker compose build と up -d --wait gui も確認する。
2. 差分を自分でレビューする。確認点：信頼しない値のエスケープ（HTML、端末、CSP）、外部送信の増加、上限のない入力、再起動・途中失敗、未確認入力による降格。
3. 不具合を直したら、直す前に失敗するテストを残す。利用者に見える変更は README.md か docs/GUIDE.md に反映する。
4. 変更点、実行した検証、未検証事項、次の一手を日本語で報告する。
