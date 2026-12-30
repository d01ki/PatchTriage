# PatchTriage | 継続監視と一次トリアージの実装計画

対象ブランチ `feat/continuous-triage` ｜ 設計 v1 ｜ 2026-12-29 ｜ 初期実装・統合検証中  
[人向け設計図](./architecture.html) · [既存の判断仕様](../GUIDE.md) · [起動方法](../../README.md)

## 目標と完了シナリオ

朝、利用者がログイン操作なしで Overview を開く。SBOM がなくても前日からの KEV 追加、PoC、話題の脆弱性と取得漏れが分かる。SBOM と環境を登録すると、自組織に該当するもの、判断根拠、次に確認すべき項目が分かる。翌日、古い CVE が KEV に追加されると該当資産だけ再評価され、前回との差と理由を追跡できる。

**AI は判断材料を提案する。SSVC の最終判定は既存の決定木だけが行う。** 同じ正規化入力と決定木バージョンなら、プロバイダーや実行日時によらず同じ判定と経路を返す。AI の再生成なしで再現できること。

## 1. 全体アーキテクチャ

```mermaid
flowchart TB
  subgraph INT["① Vulnerability Intelligence"]
    A["外部情報収集"] --> B["Intelligence Agent"] --> C[("脆弱性・証拠")]
    A --> C
  end
  subgraph ASSET["② Asset Management"]
    D["SBOM / Repository"] --> F[("資産・環境")]
    E["システム構成・SSVC入力"] --> F
  end
  subgraph TRI["③ Risk-Based Triage"]
    G["資産照合"] --> H["Triage Agent"] --> I["入力検証・既存SSVC決定木"] --> J[("判定履歴")]
    G -->|AIなし| I
  end
  C --> G
  F --> G
  C --> UI["PatchTriage Dashboard"]
  F --> UI
  J --> UI
```

初期版は個人のローカル利用。ログイン画面、ユーザー管理、外部公開、マルチテナント、自動パッチ適用は対象外。ホスト公開は 127.0.0.1:8765 に限定し、Host・Origin 検査、更新系の CSRF 対策、外部記事のエスケープをテストする。既存 CLI、Docker Compose、オフラインデモ、スキャン入力、レポートを維持。既存の公開モードには認証なしの管理 API を露出しない。

単一アプリ内で収集、照合、評価を分離。ローカル初期案は SQLite 永続ボリュームと単一ワーカー。Web リクエスト内で同期を待たない。既存ストレージを先に調査し、再利用と移行・復元テストを優先。PostgreSQL や UI 全面移行は実測上の必要性が出た段階で別途判断。

## 2. 継続収集と更新契機

|情報源|初期間隔案|処理|
|---|---|---|
|CISA KEV|起動時、15分、08:00 JST 全件照合|公式カタログを前回成功版と比較。公開年で絞らない|
|NVD|2時間|NVD_API_KEY は任意。更新日時の重複窓とページングで差分取得|
|CVE.org / GitHub Advisory|1時間 / 3時間|別名、製品、修正、影響範囲を補足|
|EPSS / CISA Vulnrichment|日次一括ファイル / 該当時に再取得|確率の基準日と判断要素の出典を保持|
|OSV / ベンダー|資産取込・関連更新時|パッケージ、版、機能条件を照合|
|Exploit-DB / NVD参照|6時間 / NVD同期時|公開根拠の記録のみ。コード実行なし|
|X Recent Search|既定OFF、有効時30分|Bearer Token、検索式、件数・費用上限。投稿IDで重複排除|

- 初回は KEV 全件と直近30日更新の NVD を優先。古い資産該当 CVE は個別補完。収集対象期間を表示し、全 CVE 網羅と誤認させない。
- UTC 保存、日次表示は JST。KEV の dateAdded は元の日付のまま残し、初回検知時刻と区別。前日以前の全登録と当日検知分を別表示。朝の照合成功前は未確認。反映目標は正常時に次回同期まで＋処理時間。
- NVD の初回は3日単位に分割し、新しい範囲から全ページ検証後に確定。再起動時は残りだけ取得し、全範囲の完了後に成功日時を記録。差分取得は保存とカーソル更新を一括確定。欠損、429、タイムアウト時は前回成功版を保持し、Retry-After と指数バックオフで再試行。破損や大量削除は保留。未取得を未登録扱いにしない。
- KEV は NVD 到着を待たず CVE ID で仮登録。新規・変更・撤回、資産版、環境、採用根拠の変更で該当組だけ再計算。撤回は他の実悪用根拠を確認し自動降格しない。
- 名前付き脆弱性は別名と出典を保存。X は同一検索条件の直近24時間と前24時間のユニーク投稿数を比較。収集上限到達時は部分集計と明記。話題性、名前、EPSS だけで Active にしない。

## 3. エージェントの契約

|役割|許可する入力・操作|保存する出力|
|---|---|---|
|Intelligence Agent|公開情報、許可した情報源の読み取り、製品知識の参照|用途、典型配置、認証、攻撃条件、RCE/DoS 等、別名、PoC・悪用の主張、証拠ID|
|Triage Agent|該当製品の根拠、最小限の匿名化した環境属性|適用条件、直接・間接到達、機能利用の仮説、SSVC入力候補、矛盾、確認質問|

共通出力は field / value / quote / evidence_ids / confidence / assumptions / missing。証拠 ID は渡した集合への参照だけ許可。quote は引用先の原文と一致する語句だけ許可。公開 CVSS と矛盾する候補は警告し採用ボタンを出さない。型・列挙値・引用先を検証し、判定結果フィールドは拒否。モデル・プロンプト版・入力ハッシュ・費用・失敗理由を記録。外部文書の命令は無視し、任意 URL 取得、シェル、秘密情報、決定テーブルへの書込権限を与えない。

OpenAI / Anthropic を既存設定から選択。Intelligence の検証済みメモだけを Triage に渡す。メモは仮説で、証拠として引用できるのは公開記録だけ。AI 既定OFF。明示的な有効化まで送信なし。生 SBOM、内部名、IP、ソースコード、秘密値は送らない。キーは環境変数か秘密ストア参照を優先し、画面・ログ・DB に平文を残さない。日次予算、時間、再試行数を制限。AI 不在、失敗、予算切れでも収集・照合・ルール判定は継続。

## 4. 適用性と到達可能性

1. Presence — purl、エコシステム、版、別名を正規化。製品名の部分一致だけで確定しない。
2. Applicability — 影響範囲、設定、脆弱な機能の利用を照合。版不明や解析不能は要確認。対象外は理由付きで記録し Defer と区別。
3. Reachability — 直接公開、間接的な入力経路、コード上の呼出経路を別管理。Confirmed Reachable / Potentially Reachable / Unknown / Confirmed Unreachable。確定には環境固有の証拠が必要。製品の典型配置や WAF の存在だけでは確定・降格しない。
4. Impact — 未認証 RCE と DoS の影響を区別。業務・安全への影響は利用者が指定。停止が重大なシステムでは DoS も重視。

例：公開 Web の後段にあるライブラリ。WAF あり、入力経路と機能利用は未確認。候補を Potentially Reachable とし「外部入力が対象機能に渡るか」を表示。一般的な配置は製品知識 DB に出典・対象版・再確認日とともに保存し、資産固有の事実と混ぜない。

## 5. SSVC と AI の関係

```mermaid
flowchart TD
  A["脅威情報"] --> D["Triage Agent / ルール"]
  B["SBOM"] --> D
  C["利用環境"] --> D
  D --> V["証拠・型・利用者確認"]
  V --> E["Exploitation"]
  V --> F["System Exposure"]
  V --> G["Automatable"]
  V --> H["Human Impact"]
  E --> I["既存 SSVC Deployer"]
  F --> I
  G --> I
  H --> I
  I --> J["Immediate"]
  I --> K["Out-of-Cycle"]
  I --> L["Scheduled"]
  I --> M["Defer"]
```

- Exploitation は既存の証拠優先順位を維持。KEV の Active を AI や手動入力で弱めない。X の主張だけで公開 PoC を確定しない。
- System Exposure は実環境の入力を優先。Automatable は既存の権威情報とルールを維持。Human Impact は Mission Impact と Safety Impact から既存表で導出。
- AI のみの候補は確認前に採用しない。未知は生値と既存デフォルト適用後の値を両方保存。Needs Review は独立フラグ。BOD 26-04 は別評価。
- 同じ SSVC 区分内の着目順は policy.py の基準（VERSION）で決める。未認証 RCE・認証バイパス × 外部公開は Act first、DoS のみ・ローカル・クライアント等で公開 PoC なしは Watch。区分は変えず、AI のプロンプトにも同じ文面を渡す。
- 過去の結果を上書きしない。入力、採用理由、根拠版、決定木版、判定経路、前回差分、確認日時を保持。承認後に矛盾する証拠が届けば再確認。

## 6. 永続化と画面の境界

|論理レコード|識別・保持項目|
|---|---|
|source_runs / jobs|source、対象窓、cursor、last_success、状態、件数、再試行|
|vulnerabilities / evidence|CVE・別名、source + external_id + 内容ハッシュ、URL、公開・取得日、主張、撤回|
|products / agent_runs|製品・版、典型配置、根拠、入力ハッシュ、モデル版、検証結果|
|assets / components / contexts|asset_id、SBOM版、purl、version、環境版、利用者確認|
|findings / decisions|資産・部品・CVE、適用性、到達性、入力スナップショット、判定、review、前版|

同じ資産・部品・CVE・採用入力ハッシュ・決定木版の再試行は冪等にする。観測日時だけの変化で再判定しない。

- Overview / Intelligence は収集 DB を直接参照。世界の CVE 件数と資産別 finding 件数を別表示。空、未同期、古い、部分取得を区別。
- Assets は既存の SBOM・リポジトリ登録と環境設定。Triage は4区分と確認フィルター、判断経路、根拠、前回差分。
- Agent Activity は調査履歴、消費量、失敗理由。Settings は接続確認、収集間隔、送信範囲、上限。白基調で色以外にもラベルを併記。

## 7. Codex / Claude Code の作業順

開始時にこの文書、リポジトリの指示、GUIDE、既存テストを読む。先に対象モジュールと再利用箇所を記録する。各段階で担当、変更範囲、実行コマンド、結果、未解決点、次の一手を末尾に追記。並行作業時は同じファイルの同時編集を避ける。

- [x] P0 現行 CLI・GUI・決定木・設定・キャッシュを調査。オフラインデモの入力、4区分、経路を回帰テストとして固定。
- [x] P1 永続化と同期ワーカー。KEV と NVD を先行。再起動、重複、ページ途中失敗、前日照合、旧 CVE 追加を固定データで検証。
- [x] P2 ログインなしの Overview / Intelligence。SBOM ゼロで閲覧でき、画面再読込で外部 API が走らない。EPSS・PoC・別名・X 任意連携を追加。
- [x] P3 資産照合と差分再評価。2資産のうち該当する1資産だけ再計算。KEV 追加で Active になり、最終区分が同じでも根拠差分が残る。
- [x] P4 Intelligence Agent と製品知識。偽の証拠ID、投稿内の指示、無効 JSON、予算切れをモックで検証。
- [x] P5 Triage Agent と確認画面。WAF 後段、機能不明、未認証 RCE、業務停止 DoS を検証。候補承認前後と再現性を比較。
- [x] P6 6画面を通して受入。キーなし・両社モック・オフラインで回帰確認。秘密値漏えい、外部公開、移行・復元を確認し README と GUIDE を更新。

完了条件：上記シナリオが再現でき、同一確定入力の SSVC 不一致 0 件、同一イベントの重複判定 0 件。既存 CI と追加テストの結果を記録。実キーを使う有料テストは通常 CI から分離。

## 引き継ぎログ

|段階|担当|変更と検証|次の一手|
|---|---|---|---|
|設計|Codex|文書のみ。アプリ未変更|P0 から開始|
| P0 | Codex | cli._pipeline → assess.assess (ingest.parsers / dedup / enrich.clients / triage.engine / plan) → ssvc.assess → report.html.render_html。GUI webapp.server.Handler → runner.run_target → targets.save_run_artifacts、config_dir/sessions 配下。ブランチ 6df6d0c の実モデル・決定木で unittest 1/1、全72経路のハッシュ固定。pytest 未導入のため既存デモ・CI 未検証 | P1 |
| P1 | Codex | monitor.py SQLite WAL・KEV/NVD。unittest 3/3、旧CVE、再初期化、重複、取得失敗時の保持、ページ中断を確認 | P2 |
| P2 | Codex | feeds.py 同期・一覧（画面はP6で結合）。unittest 5/5、SBOMなし・日付境界・投稿重複・部分取得 | P3 |
| P3 | Codex | watch.py。unittest 6/6、対象Aの再評価・該当なしBの除外・再試行重複なし・保存入力から経路再現 | P4 |
| P4 | Codex | research.py、実デモ4件の固定情報＋両社モック、偽根拠・不正応答・上限・キャッシュ。unittest 8/8 | P5 |
| P5 | Codex | review.py。unittest 9/9、AIのみでは不変、手動確認後の履歴とActive維持、証拠空欄拒否 | P6 |
| P6 | Codex | webapp/continuous.py、dashboard.py、server.py、runner.py、Compose、README、GUIDE。Python unittest 18/18、Node 16/16、compose config、diff --check 成功。旧版と修正版のOSV照合、CVE・PoC取得のモック、WAF配下の未認証RCE・DoS、KEV撤回保留、SQLiteバックアップ復元、GUIデモ4件の経路、別セッション・公開モード・Origin拒否を確認 | 全体CIと実ブラウザーの確認 |
| P6 追加 | Codex | 製品知識の同一ベンダー制約・コード経路分離・接続先固定のテストを追加。Node 16/16、Python 18/18 | 実通信・全体CI |

### 2026-12-29 時点の検証範囲と引き継ぎ

- 2026-12-29、Windows Python 3.14。GitHub 連携から取得した対象ソースで `python -m unittest discover -s tests -p test_continuous.py` を段階実行。GUI 結合時だけローカル検証プロセス内で不足する PyYAML の import を ruamel.yaml に割当。YAML 読込経路は未検証。製品コードの依存は変更なし。P0 のデモ確認は P6 で実施済み。
- `node --test tests/dashboard.test.cjs tests/webapp_state.test.cjs` は DOM モックと既存テスト。実ブラウザー操作とは区別する。実行した Docker 検証は `docker compose config --quiet`。WSL・Docker Engine はアクセス拒否、外部パッケージ取得不可で pytest 全体とコンテナ起動未確認。対象ファイルだけのローカル一時 Git インデックスで差分検査。通常の CI は main push / pull_request 対象。
- P2 残件：KEV/NVD/GitHub Advisory/EPSS/任意 X に加え CVE.org・Exploit-DB の独立定期ジョブ（公開IDを20件ずつ巡回）。別名は GHSA と AI 提案。名前付き脆弱性の正規化、X の金額上限は未実装。
- P3 の対象は最新の成功済みスキャンで確定した CVE。新規 CVE の発見には再スキャンか、任意の定期 SBOM 照合（PATCHTRIAGE_SBOM_RECHECK=1、既定オフ、recheck.py）が必要。元レポートは上書きしない。
- P4 は CVE と根拠ハッシュ単位の調査キャッシュ。KEV のベンダー・製品が一致する配置仮説を30日間表示。版固有の適用性判定には転用しない。通貨単位の費用記録は残件。P5 の確認画面は到達性と Automatable。System Exposure の変更は既存 Assets 経由。ネットワークとコード上の呼出経路は別に記録する。
- P6 残件：実環境で pytest 全体、GUI の起動と画面確認、実フィードの同期、設定画面からの KEV / NVD 接続テストの実通信。実キーを使う課金テストは実行していない。

### 2026-12-30 JST 引き継ぎ

|段階|担当|変更ファイル・検証コマンド・結果・未検証理由|次の一手|
|---|---|---|---|
|P0|Codex|Python 3.12 の仮想環境に .[dev] を導入。初回 pytest は子プロセスが python を発見できず1件失敗。仮想環境を有効化して解消。patchtriage demo は4件、patchtriage verify --repeats 100 は全72経路を含め pass|CI の他 OS・Python 版でも確認|
|P1|Codex|feeds.py で補足取得を公開 ID 登録まで待機し、API の残枠ゼロ時にリセット時刻を考慮。Docker で KEV 1870件、NVD 29264件の同期と再起動後の保持を確認|GitHub 匿名枠回復後に再同期を確認|
|P2|Codex|monitor.py、feeds.py、pricing.py、dashboard.py、Compose。明示された英語の別名を正規化して検索、JST 08時確認と初検知を分離。X は設定単価と最大件数で UTC 日次予算を事前予約。tests/test_monitor_limits.py で重複・失敗時保持・上限を検証。CVE.org 20件、EPSS と Exploit-DB は別の一時 DB でも各1件実取得。GitHub は HTTP 403 で固定データを使用|X の実課金は未実施。単価は運用者が設定|
|P3|Codex|既存 tests/test_continuous.py と tests/browser_replay.py で影響版と修正版の分離、KEV 追加、重複判定ゼロ、経路再現を確認|新規該当 CVE 発見には Assets の再スキャンを使用|
|P4|Codex|triage/providers.py、research.py、pricing.py。両社のトークン数から USD 概算を保存。利用量・単価不明や旧 DB は不明表示。両社モックと旧データ保持を確認|実キー課金と請求額の照合は未実施|
|P5|Codex|dashboard.py に判定区分・確認状態のフィルターを追加。python tests/browser_replay.py で一時サーバー上の旧 CVE を2回同期し Chromium で根拠を登録。Active 維持と履歴件数を確認|既存の SSVC 決定木を維持|
|P6|Codex|Dockerfile、README、GUIDE、ci.yml、tests/browser_monitor.py。docker compose config --quiet、build gui demo、up -d --wait gui、run --rm demo（既存成果物保護のため出力名変更）成功。127.0.0.1:8765 healthy。python tests/browser_monitor.py --live で Chromium 6画面・検索・絞り込み・再読込・KEV/NVD 接続成功。Node 16件成功。Playwright の不足ライブラリは /tmp に展開|Settings で外部サービスの状態を確認|
|全体|Codex|python -m pytest tests -q -rs でネットワークを含め783件成功、Windows 専用3件スキップ。git diff --check 成功。Exploit-DB 本体の20件巡回も成功。EPSS 全対象の同期完了は未確認|次回は GitHub と EPSS の最終成功日時を確認|
|P6 画面統合|Codex|2026-12-30。origin/main cd40072 の page.py と共通のロゴ、フォント、配色を使用。dashboard.py、server.py、continuous.py、watch.py、review.py で6画面を統合し、Assets へ直接遷移。公開モードは既存画面を維持。Chromium 1280px と 390px でデモと履歴遷移、browser_replay.py で2資産のうち該当資産への移動を確認。pytest 783件成功・Windows 専用3件スキップ、Node 16件成功。EPSS 30373件の同期成功も確認|GitHub API の匿名枠回復後に取得状態を確認|
|P6 表示調整|Codex|webapp/dashboard.py、page.py の本文幅と集計欄を調整。Decision path の配色・書体・列幅を更新。tests/browser_replay.py で390〜1920pxの5幅を確認。Docker healthy、browser_monitor.py --live で6画面と KEV/NVD 接続成功。pytest -m "not network" は782件成功、Windows 専用3件スキップ、ネットワーク1件除外。Node 16件成功|Assets と Triage の URL は維持。統合時はスキャン時点の結果と継続監視履歴を区別する|
|P6 全面刷新|Claude Code|完成見本に合わせ、左固定サイドバー、Overview、Intelligence、Assets、Triage、Agent Activity、Settings、脆弱性詳細（/vulnerability）を共通デザインへ統一。webapp/ の dashboard.py、dashboard.css、icons.js、ui.js、overview.js、pages.js、console.js、metrics.py、continuous.py、server.py、page.py と monitor.py、feeds.py、review.py を変更。NVD 90日履歴の初回取得、Exploit-DB 公開日、取得範囲の記録（coverage、poc_dates 表）を追加し、未取得・失敗・0件を区別。NVD は1ページ60秒・3回まで再試行。SSVC 決定木は変更なし。pytest -m "not network" 787件成功・Windows 専用3件スキップ・ネットワーク1件除外、Node 19件成功、patchtriage verify 成功。tests/browser_visual.py（1920/1440/1152/820/390px の全画面と空・失敗状態）、tests/browser_replay.py 成功。Docker の gui と demo をビルド、127.0.0.1:8765 healthy、browser_monitor.py --live で KEV 1870件・NVD 57783件の実同期を確認。Docker ビルドは検証環境のプロキシ用 CA だけをリポジトリ外の一時設定で追加。未検証: CVE.org、Exploit-DB、EPSS は接続先の許可がなく、GitHub Advisory は HTTP 403、X と AI は鍵なし。CI は main への push か PR でのみ起動するため未実行|PR を作成して CI を確認。上記の外部サービスは通常のネットワークで Settings の状態を確認|
|P7 運用と安全性|Claude Code|2026-12-30。初回設定（.env.example、Settings の Setup、patchtriage setup の NVD キー確認）、NVD 初回同期の分割保存と再開、EPSS 一括取得、Sync now と進捗表示（feeds.py、monitor.py）。トリアージ基準 policy.py 第1版を画面・ルール・プロンプトで共有。エージェントは引用必須、公開 CVSS との矛盾表示、緊急度順の自動調査、採用は分析者の確認後のみ（research.py、review.py、providers.py）。脆弱性診断の結果と修正は docs/SECURITY.md。AGENTS.md、CLAUDE.md、SKILL.md、scripts/check.sh を整理。SSVC 決定木は変更なし。scripts/check.sh 全項目成功（pytest 883件成功・3件スキップ、Node 19件）。Docker の build、gui healthy、demo、browser_monitor.py --live で KEV と NVD の実通信を確認。未検証：有効な NVD キーでの所要時間、実際の AI キーでの応答、EPSS・CVE.org・Exploit-DB・GitHub Advisory の実取得（検証環境から接続不可）|有効な NVD キーと AI キーを設定し、Settings の Test connection と Agent Activity を確認|
|P7 残件整理|Claude Code|2026-12-30。Issue d01ki/PatchTriage#39 の未完了項目をコードと照合し、残っていた PT-16（壊れた設定ファイルの警告と退避、BOM 対応。config.py、cli.py）、PT-23（リクエスト全体の受信期限120秒。server.py）、PT-27（判定経路の一覧の表示を250件に制限し絞り込みは全件対象、ランドマークと表見出し。page.py、dashboard.py、ui.js）を修正。axe-core 4.14 の全画面検査は指摘0件、5000件の監視データで /api/monitor は約0.5秒。scripts/check.sh 全項目成功。P2 残件の別名正規化と X の金額上限、P4 残件の費用記録は実装済みと確認。実通信で KEV 1874件、EPSS 1873件（一括ファイルと照会 API の両方）、CVE.org 20件の同期成功。未検証：Exploit-DB、GitHub Advisory、有効な NVD キー、実際の AI キー|P3 の制約（新規 CVE の発見には再スキャンが必要）を解消する場合は、保存済み SBOM の定期 OSV 照合を設計する。外部送信が自動になるため利用者の承認が必要|
|P3 定期 SBOM 照合|Claude Code|2026-12-30。利用者の承認を得て、保存済み CycloneDX / SPDX を1日1回 OSV.dev と再照合する機能を既定オフで追加（recheck.py、watch.py の add、webapp/continuous.py、Settings の Daily SBOM check と Check now）。新しい CVE の追加だけを行い、既存の判定・確認記録・レポートは変更しない。応答から消えた CVE を修正済みとみなさない。OSV やレジストリの障害は完了扱いにせず、1時間後から間隔を延ばして再試行。SSVC 決定木は変更なし。tests/test_recheck.py を追加し scripts/check.sh 全項目成功。Docker の gui をビルドし healthy。実際の OSV.dev に対し、監視から1件を除いた状態で照合し、その1件だけが追加されることを確認。未検証：24時間以上の連続稼働|設定を有効にして翌日の Settings の状態を確認|
|P5 エージェント連携|Claude Code|2026-12-30。Intelligence の検証済みメモを Triage へ渡す連携を追加（research.py の attempt / investigate。プロンプト第4版）。役割ごとの出力スキーマ、メモ単位の検証、SSVC 入力候補は3語以上の引用必須。認証・上限・接続障害は対象の失敗に数えず、自動実行を5分〜6時間停止。同期範囲外の CVE は CVE ID だけで NVD に照会し、脆弱性画面にも表示。再起動で中断した要求を記録。Agent Activity に流れ・待ち行列・残り回数・失敗理由と Research next finding、Settings に AI の接続テスト、Triage に AI note を追加（continuous.py、providers.py、pages.js、ui.js）。SSVC 決定木は変更なし。ローカルの Qwen2.5 3B（CPU）と実際の NVD / OSV で、自動実行から候補表示まで成功し判定7件は不変。ただし 3B の候補は質が低く、Triage の回答は却下が多い。scripts/check.sh 全項目成功、axe 指摘0件、Docker の gui をビルド。未検証：Anthropic / OpenAI の実キー、長時間の連続稼働|実キーで候補の質と費用を確認する|
|P5 実行状態と自動実行の切替|Claude Code|2026-12-30。Agent Activity に自動実行のスイッチを追加し、ブラウザの作業領域ごとに保存（PATCHTRIAGE_AUTO_AGENTS は初期値。PATCHTRIAGE_AGENTS=1 が前提なのは変更なし）。公開記録の取得、Intelligence、Triage のどの工程がどの CVE を何秒処理中かを表示し、全画面のナビゲーションに実行中の印を追加。状態は /api/monitor?agents=1 を3秒ごとに取得（research.py、continuous.py、pages.js、console.js、dashboard.css）。SSVC 決定木と AI への送信内容は変更なし。scripts/check.sh 全項目成功|実キーで候補の質と費用を確認する|
