# AgentRedTeaming

AgentRedTeaming は、**所有または明示的な許可を得た live system** を対象に、OpenAI互換APIを持つ Local LLM を使って attack surface の把握、並列テスト、証拠付きの検証、レポート生成を行うためのローカルファーストな Red Teaming オーケストレーション基盤を目指すプロジェクトです。

現在は **Phase 1（Core foundation）**、**Phase 2（Model Gateway）**、**Phase 3（enumeration_only scan）**、および **ローカル Web UI** を実装済みです。scan は Docker Compose 構成（worker をネットワーク分離）で実行します。認証後のテスト、脆弱性の検証（hunter / verifier）、非 HTTP サービスの調査はまだありません。実装の到達範囲と設計書との差分は、設計書の §24 にまとめています。

## 目的

認可された live system を対象とする次の Red Teaming ワークフローを、Local LLM とローカル/オンプレミス実行基盤でも実現できるように設計します。

1. 対象を認可し、テスト範囲を限定する
2. attack surface をマッピングする
3. 複数エージェントで並列にテストする
4. 最小限の非破壊的証拠で finding を検証する
5. 修正と再テストにつなげる
6. 継続的に再スキャンする

本プロジェクトは防御目的のセキュリティ検証基盤です。対象システムの所有者または明示的に権限を得た利用者だけが使用してください。

## 想定する主な機能

| 機能 | 概要 |
| --- | --- |
| Target / Scope 管理 | テスト対象ホスト、ワイルドカード、IP範囲、補助ホストを設定し、スコープ外アクセスを防ぐ |
| Attack Surface Mapping | サブドメイン、ポート、サービス、Webエンドポイント、JavaScript資産を inventory 化する |
| Authenticated Testing | 専用テストアカウントを使い、ロール・テナント差分を含む認証後ワークフローを対象化する |
| White-box Context | 任意で接続したリポジトリのルーティング、認可処理、ハンドラ情報を live testing の文脈に利用する |
| Agentic MapReduce | host / endpoint / vulnerability class / role 単位でタスクを分割し、複数 worker で並列実行する |
| Minimal Proof Validation | 脆弱性候補を最小限の非破壊的証拠で確認し、証拠なしの finding を残さない |
| Finding Aggregation | 同一 root cause の finding を dedupe し、重要度・影響範囲・再現手順を整理する |
| Report Generation | HTML / Markdown のレポートと機械可読な JSON artifact を生成する |
| Continuous Diff Scan | host、port、service、HTML、JS bundle、リリース commit の差分を検出し、変更部分だけ再テストする |

## Local LLM 方針

LLM 実行基盤は **OpenAI互換API一般** を前提に設計します。これにより、以下のようなバックエンドを差し替え可能にします。

- Ollama
- LM Studio
- vLLM
- llama.cpp server
- その他の OpenAI-compatible endpoint

設定値はソースコードへ直接書かず、将来の実装では `config.yaml` と `.env.local` に分離します。APIキーやテストアカウント情報はリポジトリへコミットしません。

## 設計上の安全原則

- スコープ検証と network egress allowlist を LLM の判断より優先する
- 対象から得たレスポンス、HTML、JavaScript、ファイル、ログは全て untrusted data として扱う
- 最小限の検証で停止し、破壊的操作・大量取得・認証情報収集・持久化・DoSを行わない
- 実ユーザーのアカウントではなく専用テストアカウントだけを使用する
- 実行ログ、証拠、LLM入出力を監査可能な形で保存し、機密情報は redaction する
- LLM の出力をそのまま実行せず、policy engine と allowlisted tool 経由で制御する

## ドキュメント

- [Local LLM版 Red Teaming 設計書](docs/local-llm-redteaming-design.html)

- [AGENTS.md](AGENTS.md)（AI コーディングエージェント / 開発者向けの作業規約と安全上の不変条件）

## 開発環境

実装言語は **Go** です（バージョンは `go.mod` に従います）。Python は使用しません。

```bash
go build ./...
go test ./...          # unit / security regression tests
go test ./internal/e2e/   # E2E テストだけを実行（検証用の対象を起動して scan を最後まで実行）
go vet ./...
gofmt -l .             # 出力が空であること
```

### E2E テストと検証用の対象

E2E テスト（`internal/e2e`）は、設定ファイル・target 定義・authorization manifest を作成し、CLI から scan を実行します。scan の対象は `internal/labtarget` の検証用サービスです。テストは `127.0.0.1` だけを使い、外部には通信しません。

| サービス | 内容 |
| --- | --- |
| Web（`labapp` の port 8081） | 商品一覧、検索・問い合わせ・ログインの form、ページ内 script が使う JSON API、`robots.txt`、`sitemap.xml`、リダイレクト |
| API（`labapp` の port 8082） | JSON API（bearer token、ページング、429 を返す endpoint、遅い応答、エラー応答）、`openapi.json` |

検証用サービスには、scan が触れてはいけないもの（trap）を置いています。除外した path への link、scope 外やメタデータアドレスへのリダイレクト、状態を変更する form と API、AI エージェント宛ての指示文です。サービスは受信したリクエストをすべて記録するので、テストは「送っていないこと」を受信側で確認します。

- 記録は各サービスの `/_lab/requests` で JSON として取得できます。trap に触れたリクエストには `trap` が付きます。`labapp` の標準出力にも同じ内容が出ます。
- アカウントは固定の検証用（`alice` / `bob` / `carol`、password は `lab-password-<名前>`）です。書き込みの操作は受け付けますが、何も変更しません。
- 意図的な脆弱性はありません。脆弱性の検証機能を実装するときに追加する予定です。

## CI（門番）

`main` への変更は pull request を通し、`T3pp31` 以外が merge する場合は `T3pp31`（code owner）の approving review を必要とします。あわせて、GitHub Actions の2つの check が両方とも成功した場合だけ merge できるようにします。コードを読まなくても merge の可否を判断できるようにすることが目的です。

| check | 内容 |
| --- | --- |
| `gate`（`.github/workflows/ci.yml`） | 下の5つの job がすべて成功したときだけ成功します |
| `guard`（`.github/workflows/guard.yml`） | 門番そのものや既存のテストを弱める変更を検出し、人の確認を求めます。default branch の定義で動くので、pull request からは書き換えられません |

`gate` がまとめる job は次のとおりです。

| job | 確認する内容 |
| --- | --- |
| static checks | `gofmt`、`go vet`、staticcheck、`go.mod` / `go.sum` の整合、workflow の lint、CI スクリプトの自己テスト、ruleset と CODEOWNERS の検証 |
| tests | 全テスト（race detector つき）、skip されたテストがないこと、パッケージごとの coverage の下限（`scripts/ci/coverage-floors.txt`） |
| e2e | 検証用の対象への scan を3回繰り返し、受信側の記録を確認 |
| e2e (Docker Compose) | image を build して Compose 構成で scan を実行。worker が対象やインターネットに直接届かないこと、scope 外の見張り用コンテナに1件も届かないことを確認 |
| known vulnerabilities | govulncheck による既知の脆弱性の確認（週1回の定期実行あり） |

CodeQL（`.github/workflows/codeql.yml`）と Dependabot（`.github/dependabot.yml`）も有効にしています。CodeQL の結果は merge の条件には含めていません。

### guard が人の確認を求める変更

CI が成功していても、次の変更を含む pull request は `guard` が失敗します。

- 門番の定義の変更: `.github/`、`scripts/ci/`、`AGENTS.md`、`internal/invariants/`
- テストが使う測定側の変更: `internal/labtarget/`、`internal/testfixture/`、`deploy/compose.e2e.yaml`
- 既存のテストファイルの行の削除・変更、テストファイルの削除・名前変更（テストの追加は対象外）
- テストを無効にできる行の追加（`t.Skip`、`testing.Short`、build constraint）

`guard` が示した項目を人が確認し、問題がなければ `T3pp31` が head commit を approve すると成功します。`T3pp31` が author で自分の pull request を approve できない場合だけ、label `guardrail-reviewed` でも承認できます。review は対象 commit が一致し、かつ head commit が届いた後に提出されたものだけが有効です。承認後の変更要求は、たとえ旧 commit に紐づいていても、新しい承認があるまで guard を通しません。最新の意見付き review が取り消された場合、以前の承認は有効なまま残りません。新しい commit が push されると label は自動で外れます。これらの承認操作は人だけが行います。

つまり、コードを読まずに merge してよいのは、`gate` と `guard` が両方とも成功し、merge する人が `T3pp31` 以外なら `T3pp31` の approving review がある pull request です。`guard` が失敗した pull request だけ、示された項目を読みます。`T3pp31` が author の pull request は、GitHub で自分の pull request を approve できないため `T3pp31` 自身が merge します。

### この仕組みが保証しないこと

- 保証するのは「既存のテストがすべて通り、テストと門番が弱められていない」ことです。テストが確認していない挙動の正しさは保証しません。新しい機能が十分にテストされているかは、coverage の下限でしか見ていません。
- エージェントが人と同じ GitHub アカウントや token を使う場合、approving review、label 付与、設定の変更を技術的には防げません。エージェントにはこれらの承認操作をさせない運用にしてください（[AGENTS.md](AGENTS.md) に規則として書いています）。

### 手元で同じ確認を実行する

```bash
go test -race -count=1 -coverpkg=./... -coverprofile=cover.out ./... && scripts/ci/coverage.sh cover.out
scripts/ci/compose-e2e.sh        # Docker が必要。127.0.0.1:8765 を使用
scripts/ci/guard.sh origin/main HEAD
scripts/ci/check-rulesets.sh
```

### 最初に1回だけ行う GitHub 側の設定

workflow はリポジトリに push されるまで動きません。push したあとに次を設定します。

```bash
# owner が author の pull request で使う guard 承認 fallback label
gh label create guardrail-reviewed --description "A human reviewed the items reported by the guard check"

# main の保護: 直接 push の禁止、pull request の必須化、gate と guard の必須化
gh api -X POST repos/T3pp31/AgentRedTeaming/rulesets --input .github/rulesets/main.json

# main の承認ルール: code owner review の必須化（T3pp31 は review 要件だけ bypass 可）
# ruleset 内の actor_id 37261985 は @T3pp31 です
gh api -X POST repos/T3pp31/AgentRedTeaming/rulesets --input .github/rulesets/main-review.json
```

承認要件は `.github/rulesets/main-review.json` だけで定義します。この ruleset の bypass は `T3pp31` に限られるため、status check など `pull_request` 以外の rule を追加してはいけません。追加すると `T3pp31` がそれらの rule も bypass できるようになります。

加えて、リポジトリの Settings で次を有効にします。

- Code security: Secret scanning と Push protection、Dependabot alerts
- Actions > General: Workflow permissions を「Read repository contents and packages permissions」にする

## Web UI（推奨の操作方法）

```bash
go run ./cmd/agentredteam ui
```

起動するとターミナルにログイン用の URL が表示されます。その URL をブラウザで開くと、以降の操作は画面で行えます。

- target の登録と編集（scope、除外、テストアカウントの参照）
- authorization manifest の作成
- DNS TXT レコードの値の発行と表示
- 認可の検証（結果は監査ログに記録されます）
- URL が scope 内かどうかの判定（通信は行いません）
- LLM の接続確認（接続先に届くか、決められた形式で応答できるか）
- scan の開始、一時停止、再開、終了（操作の前に確認画面を表示します）
- scan の進捗、endpoint map（table / filter / ER図風graph）、coverage、調査できなかった範囲の表示、レポートのダウンロード
- 監査ログの閲覧

画面は既定で `127.0.0.1:8765` だけで待ち受けます。ログイン用の token は起動のたびに変わります。

設定を変える場合は `examples/config.example.yaml` をコピーして `--app-config` で渡します。DNS TXT の確認に使う resolver は `safety.dns_resolvers` で指定します（異なる resolver が 2 つ以上必要です）。

## scan の実行（Docker Compose）

scan を実行する構成は Docker Compose です。worker は内部ネットワークだけに接続され、egress proxy を通らないと対象に到達できません。

| サービス | 役割 |
| --- | --- |
| `control` | Web UI、orchestrator、Model Gateway。LLM に接続できるのはここだけです |
| `egress-proxy` | 対象に到達できる唯一のサービス。登録された scan の、scope 内の通信だけを通します |
| `worker` | 対象の調査を行います。worker API と egress proxy にしか到達できません |
| `lab-app` | 検証用の対象（profile `lab`）。Web が port `8081`、API が port `8082` |

### lab で試す

```bash
# 1. 2 つの secret を設定（.env はコミットしません）
cp deploy/env.example .env
#    .env を開き、それぞれに `openssl rand -hex 24` の出力を設定する

# 2. サンプル対象つきで起動
AGENTREDTEAM_CONFIG=./deploy/config.compose.lab.yaml docker compose --profile lab up --build -d

# 3. ログイン用の URL を表示
docker compose logs control
```

表示された URL をブラウザで開き、次の順に操作します。

1. 「target を登録」で、scope に `lab-app`（port 制限 `8081, 8082`）を testable として登録し、除外に `examples/targets/lab.yaml` と同じ4つの path（`/admin`、`/logout`、`/api/internal/bulk-export`、`/api/v1/admin`）を指定する
2. 「manifest を作成」で、`enumeration_only` を許可する manifest を作る
3. 「scan を開始」を押す

完了すると endpoint map（table / filter）と、host / service / endpoint の関係を示す ER図風 attack surface map、coverage が表示され、レポートをダウンロードできます。終了するときは `docker compose --profile lab down` を実行します（`-v` を付けると結果も削除します）。

### 公開対象・staging を対象にする

`AGENTREDTEAM_CONFIG` を指定せずに `docker compose up --build -d` で起動します（`deploy/config.compose.yaml`）。公開対象では、authorization manifest に加えて DNS TXT レコードによる所有確認が必要です。

### 知っておくこと

- 現在の scan は `enumeration_only`（attack surface の把握のみ）です。ログインやテスト用の入力は行わず、脆弱性の検証もしません。finding が 0 件でも、脆弱性が無いことを意味しません。
- 対象は HTTP(S) だけです。ポートスイープや非 HTTP サービスの調査は行いません。
- worker は起動時にネットワークの自己検査を行います。インターネットや LLM、対象へ直接到達できる worker には task を渡しません。
- egress proxy が応答しない場合や、自己検査に合格した worker がいない場合、scan は開始しません。
- LLM は Docker ホスト上の `host.docker.internal:11434` を既定の接続先にしています（`deploy/config.compose*.yaml` の `llm.base_url`）。現在の scan は LLM を使いません。
- UI のポート `8765` がすでに使われている場合は、`compose.yaml` の `ports` と設定の `ui.port` を変更してください。

### Docker を使わずに試す（開発用）

付属の検証用サービス（`cmd/labapp`）を自分のマシンで動かし、アプリ内蔵の egress proxy で scan を実行できます。scope とアドレスの検査は行われますが、コンテナによるネットワーク分離はありません。自分のマシン上の lab 以外には使わないでください。

```bash
go run ./cmd/labapp        # 検証用の対象（Web 127.0.0.1:8081、API 127.0.0.1:8082）
# 別のターミナルで
go run ./cmd/agentredteam target add --config examples/targets/host-lab.yaml --app-config examples/config.lab.yaml
go run ./cmd/agentredteam ui --app-config examples/config.lab.yaml
```

`examples/config.lab.yaml` は `egress.embedded_dev_proxy: true` を指定しています。Docker Compose 構成でもこの指定でもない場合、scan は開始されません。

## CLI（自動化・CI 向け）

```bash
# authorization manifest に記載する scope hash を表示（--config の短縮形として -c も使用可）
go run ./cmd/agentredteam target scope-hash --config examples/targets/lab.yaml

# target を登録（scope / exclusion / credential ref を DB に保存）
go run ./cmd/agentredteam target add --config examples/targets/example-staging.yaml

# 公開対象の DNS TXT verification token を発行し、公開すべき record を表示
# token は target と scope hash に紐づけて DB に保存され、scope を変えない限り同じ値を返す
go run ./cmd/agentredteam target dns-token --config examples/targets/example-staging.yaml

# target config + authorization manifest を検証
# 公開対象は異なる resolver を 2 つ以上指定する。token は保存済みのものを使う
go run ./cmd/agentredteam target validate --config examples/targets/example-staging.yaml \
  --resolver 1.1.1.1 --resolver 8.8.8.8

# lab target の検証（DNS TXT は不要）
go run ./cmd/agentredteam target validate --config examples/targets/lab.yaml --app-config examples/config.lab.yaml

# URL が scope 内かをオフラインで判定（通信は行わない）
go run ./cmd/agentredteam scope check --config examples/targets/example-staging.yaml https://app.staging.example.test/

# scan を実行（開発用構成のみ。完了まで待つ。Ctrl+C で終了。Compose 構成では UI から開始します）
go run ./cmd/agentredteam scan run --target host-lab --app-config examples/config.lab.yaml

# scan の状態確認と操作（別プロセスで実行中の scan にも有効）
go run ./cmd/agentredteam scan status --scan SCAN_ID --app-config examples/config.lab.yaml
go run ./cmd/agentredteam scan pause  --scan SCAN_ID --app-config examples/config.lab.yaml
go run ./cmd/agentredteam scan resume --scan SCAN_ID --app-config examples/config.lab.yaml
go run ./cmd/agentredteam scan stop   --scan SCAN_ID --app-config examples/config.lab.yaml

# レポートの場所と finding の一覧
go run ./cmd/agentredteam report export --scan SCAN_ID --format html --app-config examples/config.lab.yaml
go run ./cmd/agentredteam findings list --scan SCAN_ID --app-config examples/config.lab.yaml

# LLM の接続先と structured output の動作を確認
go run ./cmd/agentredteam llm check

# SQLite schema を作成
go run ./cmd/agentredteam db init
```

## ディレクトリ構造

```text
.
├── README.md
├── AGENTS.md
├── go.mod / go.sum
├── Dockerfile / compose.yaml # Docker Compose 構成（control / egress-proxy / worker / lab-app）
├── .github/                 # GitHub Actions（gate / guard / CodeQL）、Dependabot、main の ruleset
├── scripts/ci/              # CI スクリプト（guard、coverage の下限、Compose の E2E）
├── deploy/                  # Compose 用の設定と .env の雛形、E2E 用の overlay
├── cmd/agentredteam/        # CLI エントリポイント
├── cmd/labapp/              # 検証用の対象（Web と API）を起動するコマンド
├── internal/
│   ├── enums/               # 固定 enum
│   ├── config/              # config.yaml loader（安全側 default と上限検証）
│   ├── netutil/             # host 正規化、アドレス分類（禁止アドレス帯）
│   ├── target/              # target / scope / exclusion / credential ref / manifest、scope hash
│   ├── scope/               # ScopeMatcher（URL判定・path除外・接続時アドレス検証）
│   ├── authz/               # manifest + DNS TXT + lab mode 検証、実行中の再検証
│   ├── snapshot/            # immutable policy snapshot、supporting host の追記のみの amendment
│   ├── policy/              # Policy Engine、test object ledger
│   ├── artifacts/           # scan.json / endpoints.jsonl / findings.jsonl / coverage_matrix.json
│   ├── db/                  # SQLite schema
│   ├── redact/              # secret redaction
│   ├── audit/               # JSONL audit log
│   ├── logging/             # 構造化ログ（JSON Lines、redaction）
│   ├── invariants/          # 不変条件のソースレベル検査（テストのみ）
│   ├── llm/                 # Model Gateway（OpenAI 互換 client、structured output 検証）
│   ├── ratelimit/           # 中央 rate limiter（全体 + ホストごと）
│   ├── egress/              # egress proxy（scope・アドレス検査、DNS 解決の代行）
│   ├── httpclient/          # scope 判定つき HTTP client
│   ├── recon/               # attack surface mapping（読み取りのみ）
│   ├── orchestrator/        # scan の状態遷移、pause / resume / stop、worker API
│   ├── workerapi/           # orchestrator と worker の間のメッセージ定義
│   ├── worker/              # worker プロセス（task の実行、ネットワーク自己検査）
│   ├── report/              # artifact と HTML / Markdown レポート
│   ├── web/                 # ローカル Web UI（html/template、認証・CSRF・Host 検証・CSP）
│   ├── cli/                 # CLI 実装
│   ├── labtarget/           # 検証用の対象（Web / API、リクエストの記録と trap）
│   ├── e2e/                 # E2E テスト（CLI から検証用の対象を scan。テストのみ）
│   └── testfixture/         # テスト用 fixture
├── examples/                # config / target / authorization manifest の例
└── docs/
    └── local-llm-redteaming-design.html   # 設計書
```

実装は設計書のロードマップ（§19）に沿って、`orchestrator`、`model gateway`、`recon`、`egress proxy`、`hunter`、`reporter` などを段階的に追加します。
