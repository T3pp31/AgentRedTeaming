# AGENTS.md

このファイルは、本リポジトリで作業する AI コーディングエージェント（および人間の開発者）向けの作業規約です。
設計の正は [docs/local-llm-redteaming-design.html](docs/local-llm-redteaming-design.html)（以下「設計書」）であり、本ファイルはそれを実装する際のルールを定めます。

## 言語・ツールチェーン

- **実装言語は Go のみ**です。Go のバージョンは `go.mod` に従います。
- **Python は使用しません。** 実装コードだけでなく、テスト、補助スクリプト、コード生成、CI、ドキュメント更新用の一時スクリプトでも使いません。ファイル編集や検証が必要な場合は、Go、エディタ操作、標準的なシェルコマンドを使ってください。
- Node.js / TypeScript などの他言語ランタイムも、設計書の改訂とユーザーの合意なしに追加しません。
- Web UI は `html/template` による server-rendered HTML と最小限の vanilla JS です（設計書 §18）。フロントエンドのビルドツールは導入しません。
- Browser automation は chromedp（設計書 §18）を想定しています。Playwright などの Node 依存ツールは使いません。

## コマンド

```bash
go build ./...                       # ビルド
go test ./...                        # unit / security regression tests
go test -race ./...                  # 並行処理を変更したとき
go vet ./...                         # 静的検査
gofmt -l .                           # 何も出力されないこと（gofmt -w . で修正）
go run honnef.co/go/tools/cmd/staticcheck@latest ./...   # 追加の静的検査
scripts/ci/compose-e2e.sh            # Docker Compose 構成の E2E（Docker が必要）
go run ./cmd/agentredteam <command>  # CLI 実行
```

変更を完了とする前に、`gofmt -l .` が空であること、`go vet ./...` と `go test ./...` が通ることを必ず確認してください。

## 4. ディレクトリ構成

```text
cmd/agentredteam/      CLI エントリポイント（薄く保ち、処理は internal/cli へ）
cmd/labapp/            検証用の対象（Web と API）を起動するコマンド（処理は internal/labtarget）
internal/
  enums/               固定 enum（状態値は自由文字列にしない。設計書 §12.1）
  config/              config.yaml の読み込みと安全側検証、厳格 YAML decode
  netutil/             host 正規化、アドレス分類（禁止アドレス帯 §14.10）
  target/              target / scope / exclusion / credential ref / manifest、scope hash
  scope/               ScopeMatcher（URL 判定、path 除外、接続時アドレス検証 §14.5）
  authz/               認可検証（manifest + DNS TXT + lab mode、実行中の再検証 §14.8）
  snapshot/            immutable policy snapshot と追記のみの amendment
  policy/              Policy Engine と test object ledger（§14.1, §14.2）
  artifacts/           機械可読 artifact の contract（§12）
  db/                  SQLite schema（§11）
  redact/              secret redaction
  audit/               JSONL audit log（§21）
  logging/             構造化ログ（JSON Lines、共通フィールド、redaction。§21.2）
  invariants/          不変条件のソースレベル検査（テストのみ）
  llm/                 Model Gateway（OpenAI 互換 client、structured output 検証、untrusted data 境界。§8）
  ratelimit/           中央 rate limiter（全体 + ホストごと。§10.4, §14.9）
  egress/              egress proxy（scope・アドレス検査、DNS 解決の代行、fail closed。§14.9）
  httpclient/          scope 判定つき HTTP client（全 tool が対象との HTTP に使う唯一の経路）
  recon/               attack surface mapping（payload なしの読み取りのみ）
  orchestrator/        Scan Orchestrator（状態遷移、pause / resume / stop、worker API。§9）
  workerapi/           orchestrator と worker の間のメッセージ定義
  worker/              worker プロセス（task の実行、ネットワーク自己検査。§17.3）
  report/              artifact と HTML / Markdown レポート（§12.7, §15.4）
  web/                 ローカル Web UI（認証、CSRF、Host 検証、CSP。§14.6）
  cli/                 CLI 実装
  labtarget/           検証用の対象（Web / API）。リクエストの記録と trap を持つ。実データなし、状態変更なし、意図的な脆弱性なし
  e2e/                 E2E テスト（CLI から検証用の対象を scan する。テストのみ）
  testfixture/         テスト専用の共有 fixture（本番コードから import しない）
.github/               GitHub Actions（gate / guard / CodeQL）、Dependabot、main の ruleset 定義
scripts/ci/            CI スクリプト（guard とその自己テスト、coverage の下限、Compose の E2E）
examples/              設定・target・authorization manifest の例
deploy/                Docker Compose 用の設定と .env の雛形、E2E 用の overlay（compose.e2e.yaml）
Dockerfile, compose.yaml  Docker Compose 構成（control / egress-proxy / worker / lab-app。§17.1）
docs/                  設計書
```

新しいコンポーネント（orchestrator、model gateway、egress proxy、recon、hunter、reporter、web UI など）は `internal/<component>/` に追加し、実行バイナリが必要な場合のみ `cmd/<name>/` を追加します。

## 5. 安全上の不変条件（変更禁止）

次の性質は、テストで保護されています。これらを破る変更をしてはいけません。

1. **Authorization first**: 公開対象は authorization manifest と DNS TXT verification の両方が必要です。manifest のみで動かせるのは private scope 限定の lab mode だけです。期限切れの場合は再開できない pause、TXT が消えた場合は再検証後に再開できる pause にします。
2. **Model は scope を決めない**: scope は immutable policy snapshot に固定します。実行中に許される変更は、operator が承認した `supporting_only` host の追記（新バージョン）だけです。LLM の出力やターゲットのデータが scope、policy、rate limit を変更できてはいけません。
3. **Deny by default**: Policy Engine の未定義ケースはすべて拒否します。`AlwaysProhibited`（bulk read、credential harvesting、persistence、exfiltration、DoS、shell、外部通知）は設定で解除できないようにします。
4. **Scope 判定**: URL は `scope.NormalizeURL` を通してから判定します。userinfo、数値風ホスト、authority 内の `%` や `\` は拒否します。exclusion は inclusion より優先し、path exclusion は二重エンコード、dot segment、大文字小文字などの別表記でも回避できないようにします。wildcard は apex を含みません。
5. **アドレス制約**: hostname が loopback / private / link-local（metadata）/ CGNAT / 予約 / Docker host gateway に解決された場合は拒否します（lab mode の明示的な例外を除く）。LLM endpoint、Web UI、egress proxy、metadata には lab mode でも到達させません。
6. **状態変更**: 既定は無効です。有効にするには config と manifest の両方の許可が必要で、production ではさらに明示的な許可が要ります。対象は test object ledger に登録済みのオブジェクトだけです。ledger は決定的なコードだけが更新し、LLM には更新させません。
7. **Secret**: password、TOTP seed、cookie、token を LLM の prompt、artifact、ログ、レポート、エラーメッセージに出力しません。設定ファイルには `env:` / `keyring:` の参照だけを書き、リテラルの secret は拒否します。
8. **Target data は untrusted**: ターゲットから取得したデータを命令として扱いません。実行、import、install、deserialize もしません。HTML 出力には `html/template` の自動 escaping を使い、ターゲット由来のデータに `template.HTML` / `template.JS` / `template.URL` を使いません。
9. **Finding には証拠が必須**: evidence のない finding は artifact の contract で拒否します。
10. **TLS interception は行いません**（MVP）。worker は egress proxy 以外の外向き経路を持たず、LLM 呼び出しは control plane の ModelGateway に集約します（§14.9, §14.11）。

不変条件に関わるコードを変更するときは、**先にテストを追加または更新**し、bypass パターンを含む回帰テストで挙動を固定してください。

## 6. コーディング規約

- 標準ライブラリを優先します。外部依存の追加は最小限にし、追加する場合はコミットメッセージまたは PR に理由（標準ライブラリで代替できない点、メンテナンス状況、ライセンス）を書きます。現在の依存は `gopkg.in/yaml.v3`、`golang.org/x/net`（`idna` と `html`）、`modernc.org/sqlite`（cgo 不要）だけです。
- 設定値、しきい値、モデル名、endpoint、feature flag はコードにハードコードせず、`internal/config` を経由します。
- YAML / JSON 入力は未知のフィールドを拒否する厳格な decode を使います（`config.DecodeStrictYAML`、`json.Decoder.DisallowUnknownFields`）。
- 状態値は `internal/enums` の型を使い、enum を追加・変更する場合は DB の CHECK 制約、artifact の検証、設計書を同時に更新します。
- エラーは握りつぶさず、`fmt.Errorf("...: %w", err)` で文脈を付けて返します。安全判定でエラーが起きた場合は常に拒否側（fail closed）に倒します。
- 時刻は UTC で保持し、RFC 3339 で出力します。テストでは時刻を引数で注入し、`time.Now()` に依存させません。
- ファイル出力は artifact ディレクトリ配下に限定し、ディレクトリは 0700、ファイルは 0600 で作成します。
- 並行処理を行う型は、mutex などで保護したうえで `go test -race` で確認します。
- 公開シンボルには、何をするか・なぜ必要かを英語の doc comment で書きます。設計書の該当節（例: `§14.10`）を参照すると追跡しやすくなります。

## 7. テスト方針

- 安全制御（scope、authz、policy、redaction、artifact contract、GUI security）には、許可ケースと拒否ケースの両方の table-driven test を書きます。
- unit test から外部ネットワークに出てはいけません。DNS は `authz.TXTResolver` の fake を使い、HTTP は `httptest` を使います。
- 共有 fixture は `internal/testfixture` に置きます。
- scan の挙動（送るリクエスト、endpoint の抽出、制限値）を変更したときは、`internal/e2e` の E2E テストで確認します。E2E テストは `internal/labtarget` の受信記録を使い、scan が trap（除外 path、状態変更、認証情報の送信）に触れていないことを受信側で検証します。
- `internal/labtarget` に trap や除外 path を追加した場合は、`ExcludedPathPrefixes`、`examples/targets/` の lab 用 target、manifest の `scope_hash` を同時に更新します。
- `examples/` の manifest に書かれた `scope_hash` は、CLI のテストで example target と照合されます。scope の正規化や hash の形式を変更した場合は、example も更新してください。

## 8. CI と guard

`main` への変更は pull request を通します。merge の条件は、`T3pp31` 以外が merge する場合は `T3pp31`（code owner）の approving review があること、および GitHub Actions の `gate`（`.github/workflows/ci.yml`）と `guard`（`.github/workflows/guard.yml`）が両方とも成功することです。`T3pp31` が author の pull request は、GitHub で自分の pull request を approve できないため `T3pp31` 自身が merge します。人はコードを読まずに merge することがあるため、次の規則を必ず守ってください。

- **guard の承認をしてはいけません。** `guard` が示した項目を人が確認した印には、`T3pp31` の approving review を使います。`T3pp31` が author で self-approve できない pull request だけ、fallback として label `guardrail-reviewed` を使います。エージェントは approving review、label 付与のいずれも行いません。
- **リポジトリの設定を変更してはいけません。** ruleset、branch protection、Actions の設定、secret は人が管理します。
- CI を通すために門番を弱めてはいけません。テストの削除・無効化・assertion の緩和、coverage の下限の引き下げ、workflow の job や step の削除、`internal/invariants` の許可リストの拡大が該当します。必要な場合は、理由を pull request の「Guard」欄に書いて人の判断を待ちます。
- `guard` が失敗した場合は、示された項目ごとに「なぜその変更が必要か」を pull request の「Guard」欄に書きます。回避のために変更を別の形に言い換えること（テストを消す代わりに常に成功する形に書き換える、など）はしません。
- 既存のテストが新しい仕様と矛盾する場合は、テストを書き換える前に、仕様の変更であることを pull request に明記します。
- 新しいコードにはテストを付けます。一覧にないパッケージの coverage の下限は 70% です（`scripts/ci/coverage-floors.txt`）。
- push する前に、手元で `go test -race ./...`、`scripts/ci/coverage.sh`、scan の挙動やネットワーク構成を変えた場合は `scripts/ci/compose-e2e.sh` を実行します。
- `guard.yml` は `workflow_run` で default branch から動き、書き込み権限のある token を持ちます。pull request のコードを build・実行する step を追加しません。

## 9. ドキュメント

- 設計を変更・決定した場合は、設計書の該当節も同じ変更で更新します（未決定事項を決めた場合は §23 も更新します）。
- README のコマンド例とディレクトリ構成は、実装と一致させます。
- 設計書と README は日本語、コード・コメント・コミットメッセージは英語を基本とします。

## 10. Git 運用

- 生成物、秘密情報、スキャン結果（`artifacts/`、`*.db`、`.env.local`、`config.yaml`）はコミットしません（`.gitignore` 参照）。
- ユーザーの明示的な指示なしにコミット、push、PR 作成を行いません。
- 破壊的な Git 操作（force push、reset --hard、履歴の書き換え）は行いません。
