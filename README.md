# kproxy

Go 製の軽量な公開フォワードプロキシです。HTTP/1.1、HTTP/2、HTTP/3、SOCKS5 の中継を提供します。運営者向けの日本語ダッシュボードから、稼働状況、利用者、通信制限、アクセスログを確認できます。

- HTTP 転送、CONNECT による TCP トンネル、HTTP/1.1 の WebSocket Upgrade
- 接続元と宛先ごとの接続・帯域制限、要求レート制限、自動 BAN、宛先 ACL、QUIC Retry
- 日英の案内・エラー表示、`Proxy-Status`、`/.well-known/security.txt`、バージョン非表示
- 送受両側の IP とポートを記録する日次ログ、SHA-256 ハッシュチェーン、CSV・テキスト・元の JSONL 出力
- Go バイナリに埋め込まれた管理画面。フロントエンドのビルドや外部 CDN は不要です。

[使い方と設定例（Wiki）](https://github.com/KuronekoServer/kproxy/wiki) · [変更履歴](CHANGELOG.md)

## GitHub Releases からインストール

[Releases](https://github.com/KuronekoServer/kproxy/releases) で Linux amd64・arm64 向けの `tar.gz`、Debian 系の `.deb`、RHEL 系の `.rpm` から選びます。公開前の設定、外部からの確認、ログ保全は [公開運用手順](docs/DEPLOY.md) を参照してください。

### ダウンロードと検証

GitHub CLI (`gh`) で認証してから、空の作業ディレクトリで実行します。`ver` は対象ファイルがあるリリースに合わせます。次の例は tar.gz 用です。Ubuntu では `format=deb`、AlmaLinux・Rocky Linux・RHEL 9 / 10 では `format=rpm` に変更します。いずれかの検証に失敗した場合はインストールを中止してください。

```bash
set -euo pipefail
repo=KuronekoServer/kproxy
ver=0.7.0
format=tar
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo '未対応の CPU です' >&2; exit 1 ;;
esac
case "$format" in
  tar) asset="kproxy_${ver}_linux_${arch}.tar.gz" ;;
  deb) asset="kproxy_${ver}-1_${arch}.deb" ;;
  rpm) asset="kproxy-${ver}-1.$(uname -m).rpm" ;;
esac
gh release download "v$ver" -R "$repo" -p SHA256SUMS -p "$asset"
for file in SHA256SUMS "$asset"; do
  gh attestation verify "$file" -R "$repo" --source-ref "refs/tags/v$ver" \
    --signer-workflow "$repo/.github/workflows/release.yml"
done
awk -v asset="$asset" '$2 == asset { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS \
  | sha256sum --check --strict
```

ダウンロードしたファイルに `OK` が表示されたことを確認し、同じシェルで選んだ形式の手順だけを実行します。

### tar.gz

```bash
tar -xzf "$asset"
sudo install -m 0755 kproxy /usr/local/bin/kproxy
/usr/local/bin/kproxy version
cp config.example.yaml config.yaml
```

ローカルで試す場合は `kproxy serve -config config.yaml` を実行します。常駐させる場合は同梱の `deploy/kproxy.service` と下記の systemd 手順を使います。

### RPM（AlmaLinux・Rocky Linux・RHEL 9 / 10）

[署名付き DNF リポジトリ](#dnf-でインストールrhel-系) を使うと、次回以降は `dnf upgrade` で更新できます。以下は GitHub Releases から単体の RPM を取得した場合の手順です。

x86_64 と aarch64 に対応し、9 と 10 で同じ RPM を使います。RHEL 系のバージョン 8 は対象外です。上の手順で `format=rpm` を選び、RPM と `SHA256SUMS` のビルド証明とチェックサムを確認してから実行します。

```bash
sudo dnf install "./$asset"
/usr/bin/kproxy version
sudoedit /etc/kproxy/config.yaml
```

初回は無効・停止状態です。待受と利用元はループバックに限り、管理画面は無効です。`server.abuse_contact`、運営者名、待受と `acl.allow_client_cidrs` を確認してから `sudo systemctl enable --now kproxy` で起動します。更新時も新しい RPM を同じ手順で検証します。[更新と削除時のデータの扱い](docs/PACKAGING.md#rpm)

### .deb

```bash
sudo apt install "./$asset"
/usr/bin/kproxy version
sudoedit /etc/kproxy/config.yaml
```

初回インストール時はサービスが無効で停止しています。設定と起動方法は次の PPA 版と共通です。GitHub の .deb は新しい Release を検証して手動で更新します。両パッケージの版番号の違いは [配布手順](docs/PACKAGING.md) を参照してください。

## DNF でインストール（RHEL 系）

AlmaLinux・Rocky Linux・RHEL の 9 / 10（x86_64・aarch64）に対応しています。リポジトリを一度登録すると、通常の DNF 更新で kproxy の新版を受け取れます。

```sh
curl -fsSL https://kuronekoserver.github.io/kproxy/kproxy.repo -o kproxy.repo
cat kproxy.repo
sudo install -m 0644 kproxy.repo /etc/yum.repos.d/kproxy.repo
sudo dnf --refresh install kproxy
kproxy version
```

初回はパッケージ用とメタデータ用で鍵の確認が別々に出る場合があります。表示された指紋が次の値と一致することを確認してから承認してください。

```text
761C 8866 4AD2 E617 0C2D 8F17 5920 2A1F ABDC 3D51
```

初回インストール後は停止状態です。`sudoedit /etc/kproxy/config.yaml` で待受、利用元、転送先と運営情報を確認し、`sudo systemctl enable --now kproxy` で起動します。既に RPM をインストールしている場合は、同じリポジトリを登録して `sudo dnf --refresh upgrade kproxy` を実行します。同一バージョンの再インストールは不要です。更新で稼働中のサービスが再起動するため、実施時刻を調整してください。

## aptでインストール (Ubuntu PPA)

[Launchpad の PPA](https://launchpad.net/~kuronekoserver/+archive/ubuntu/kproxy) から Ubuntu 22.04・24.04・26.04・26.10（amd64・arm64）向けに配布します。

```sh
sudo apt install software-properties-common
sudo add-apt-repository ppa:kuronekoserver/kproxy
sudo apt update
sudo apt install kproxy
sudoedit /etc/kproxy/config.yaml
```

インストール直後はサービスが無効で停止しています。設定例は HTTP と SOCKS5 をループバックに限定し、管理画面を無効にしています。`server.abuse_contact`、運営者名、リスナー、`acl.allow_client_cidrs` を確認してください。許可リストを空にすると全利用元が許可されます。設定後に起動します。

```sh
sudo systemctl enable --now kproxy
systemctl status kproxy
```

ログは `/var/log/kproxy`、BAN は `/var/lib/kproxy/bans.json` に保存します。`apt remove` では両方が残り、**`apt purge` では証跡を含めて削除されます**。[PPA の構築と検証](docs/PACKAGING.md)も参照してください。

## ビルドと起動

Go 1.26.12 以降を使います。Windows では実行ファイル名を `kproxy.exe` に変更してください。通常のビルドでは `kproxy version` が `kproxy dev`、タグ v0.7.0 の配布版では `kproxy 0.7.0` を表示します。

```sh
go build -trimpath -o kproxy ./cmd/kproxy
cp config.example.yaml config.yaml
./kproxy serve -config config.yaml
```

別のターミナルから HTTP 転送と SOCKS5 を確認できます。

```sh
curl --proxy http://127.0.0.1:8080 https://example.com/
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

設定例ではリスナーと利用元の両方をループバックに限定しています。運営情報を設定し、許可する利用元の範囲を決めてから公開してください。利用元 ACL の `allow_client_cidrs: []` は全許可です。既定の HTTP 受付を無効にする場合は `listen.http: []` を明示してください。

## リスナーとクライアント

ポートは構成例です。同じ数字を使う場合でも TCP と UDP の公開設定は個別に行います。

| 設定 | ポート例 | プロキシまでの通信 | 対応クライアント例 |
| --- | --- | --- | --- |
| `listen.http` | 8080/TCP | 平文 HTTP/1.1 | curl の `--proxy http://…`、ブラウザーの HTTP プロキシ設定 |
| `listen.https` | 8443/TCP | TLS、ALPN で HTTP/1.1 または HTTP/2 | HTTP/2 対応ビルドの curl の `--proxy-http2 --proxy https://…`、HTTPS プロキシを指定した Chromium |
| `listen.http3` | 8443/UDP | QUIC、HTTP/3 | HTTP/3 プロキシ対応を有効にした curl 8.21.0 以降の実験的な `--proxy-http3 --proxy https://…` |
| `listen.socks5` | 1080/TCP | 平文 SOCKS5 | curl の `--proxy socks5h://…` |
| `listen.socks5_tls` | 1081/TCP | TLS 内の SOCKS5 | TLS クライアントモードの stunnel と、ローカルの stunnel に接続する SOCKS5 クライアント |
| `dashboard.listen` | 9090/TCP | HTTPS またはローカル HTTP | ブラウザー。初期状態では無効 |

一般のブラウザーや配布版 curl で使える HTTP/3 プロキシは限られます。宛先との HTTP/3 対応と、プロキシへの HTTP/3 対応は別々に確認してください。通常の curl やブラウザーの SOCKS5 設定は平文の SOCKS5 を使います。stunnel を使う場合はループバックで受け付け、`verifyChain = yes` と `checkHost` でプロキシ証明書を検証してください。 [curl マニュアル](https://curl.se/docs/manpage.html) · [Chromium のプロキシ仕様](https://chromium.googlesource.com/chromium/src/+/main/net/docs/proxy.md) · [stunnel の認証設定](https://www.stunnel.org/auth.html)

SOCKS5 は CONNECT のみを受け付けます。HTTP/3 の CONNECT-UDP、拡張 CONNECT、SOCKS5 の BIND と UDP ASSOCIATE は未対応です。CONNECT や SOCKS5 のトンネル内で行われる TLS 通信は中継します。

## 設定

全項目は [config.example.yaml](config.example.yaml) に記載しています。

| 設定 | 用途 |
| --- | --- |
| `server` | 運営者名、通報連絡先、表示名、タイムゾーン、自身の外部 IP |
| `listen`、`tls` | プロトコルごとの受付アドレス、PEM 証明書と秘密鍵 |
| `limits`、`acl`、`socks5` | 接続・帯域・時間の上限、利用元と宛先の許可・拒否範囲 |
| `autoban` | 自動 BAN のしきい値、期間、免除対象。自動と手動の BAN を同じ状態ファイルに保存 |
| `log` | ログの保存先、保管期間、圧縮、ハッシュ、URL と User-Agent の記録範囲 |
| `dashboard` | 管理リスナー、管理者の資格情報、接続元許可リスト |

TLS ハンドシェイクの際に、前回の確認から1分を超えていれば証明書ファイルの更新時刻を確認します。更新を検出すると、証明書と秘密鍵を再読込します。その他の設定は再起動で反映します。

### 案内ページの設定

ブラウザーでプロキシのアドレスを開くと、接続方法、利用上の注意、不正利用の通報先を表示します。接続表にはループバック以外の有効なプロキシリスナーを掲載します。アクセスログの保存日数は `log.retention_days` が正のときに表示します。

案内・エラーページには `X-Robots-Tag: noindex, nofollow` を付けます。接続先からの応答には追加しません。`/robots.txt` でもクロールを拒否します。

| 設定 | 用途 |
| --- | --- |
| `server.service_name` | 案内ページのタイトルと見出し、エラーページのサイト名。空文字で「公開プロキシ」または `Public proxy` |
| `server.service_description` | 案内ページの見出しの下に表示する説明文。空文字で既定の説明 |
| `server.terms_url` | 利用規約へのリンク。空文字の場合は `server.policy_url` を使用 |
| `server.privacy_url` | プライバシーポリシーへのリンク。空文字で省略 |
| `server.policy_url` | `server.terms_url` の旧設定名。両方を設定した場合は `server.terms_url` が優先 |

サービス名と説明は、それぞれ100文字、500文字以内の UTF-8 テキストで指定します。制御文字は使用できません。3つの URL 設定には、ホスト名を含みユーザー情報を含まない HTTP(S) URL を指定します。設定したリンクは案内ページのアクセスログの説明の直下と、エラーページの連絡先の下に表示します。案内とエラーの表示言語は `Accept-Language` で選び、既定は日本語です。案内ページでは `?lang=en` または `?lang=ja` で切り替えられ、設定した名前と説明はどちらの言語でも同じ内容を表示します。

### 宛先ポートの指定

`acl.allowed_ports`（HTTP 転送）、`acl.connect_ports`（HTTPS などの CONNECT）、`socks5.allowed_ports` には、単一の番号と両端を含む範囲を混在させられます。たとえば `[80, 443, "8000-8099"]` は 80、443、8000～8099 番を許可します。番号は 1～65535 で、`[]` はその方式の外部転送をすべて拒否します。

```yaml
acl:
  allowed_ports: ["1-24", "26-65535"]
  connect_ports: ["1-24", "26-65535"]
socks5:
  allowed_ports: [80, 443]
```

上記が既定値です。HTTP 転送と CONNECT は 25 番を除く全ポートを許可します。既存の設定で明示したリストはそのまま適用されます。**CONNECT はトンネル内のプロトコルを検査しないため、HTTPS 以外の TCP 通信も通ります。** 公開時は用途に合わせて許可リストと送信側ファイアウォールを設定してください。

### Squid の設定との対応

| Squid | kproxy | 用途 |
| --- | --- | --- |
| `visible_hostname` | `server.visible_hostname` | 表示する運営ホスト名 |
| `cache_mgr` | `server.abuse_contact` | 案内に掲載する連絡先 |
| `httpd_suppress_version_string` | `server.suppress_version` | プロキシの案内・応答のバージョン文字列 |
| `via`、`forwarded_for` | `server.via`、`server.forwarded_for` | 転送時の Via と X-Forwarded-For |
| `http_port`、`https_port` | `listen.http`、`listen.https`、`tls.*` | 平文・TLS リスナー |
| `acl Safe_ports`、`acl SSL_ports` | `acl.allowed_ports`、`acl.connect_ports` | 通常の転送・CONNECT の許可ポート |
| `acl … src`、`acl … dst`、`acl … dstdomain` と `http_access` | `acl.allow_client_cidrs`、`acl.deny_client_cidrs`、`acl.deny_dest_cidrs`、`acl.deny_domains` | 利用元と接続先のアクセス制御 |
| `request_header_max_size` | `limits.max_header_bytes` | ヘッダーのサイズ上限 |
| `strip_query_terms` | `log.strip_query` | URL クエリをログから除外 |
| `access_log` | `log.dir`、`log.retention_days`、`log.compress`、`log.hash_chain` | 日次 JSONL の保存・圧縮と保全 |

### 管理画面を開く

`./kproxy hash-password` でパスワードを入力し、生成された bcrypt ハッシュを設定します。

```yaml
dashboard:
  enabled: true
  listen: "127.0.0.1:9090"
  username: admin
  password_hash: 'ここを生成されたハッシュで置き換える'
  allowed_cidrs: ["127.0.0.1/32", "::1/128"]
  tls: false
```

起動後に [http://127.0.0.1:9090/](http://127.0.0.1:9090/) を開き、設定したユーザー名と元のパスワードで認証します。別ホストからは SSH ポート転送を使うか、管理ネットワークのアドレスに限定してリッスンし、`tls: true` と証明書を設定してください。CIDR は直近の接続元 IP で判定します。

概要は10秒ごとに更新され、直近1時間の時系列を表示します。セッションの切断、利用者の BAN、BAN の一覧・追加・解除、アクセスログの検索・出力・検証が行えます。BAN した利用者の既存トンネルを終了するにはセッション画面から切断します。管理画面内のバージョンは「設定」に表示されます。操作監査とログ照会の詳細は [ログ運用ガイド](docs/LOGGING.md) を参照してください。

## 悪用と過負荷への対策

- `limits.per_ip_log_per_day` は利用者ごとの1日分のアクセスログ上限です。既定は `128MB`（128 MiB）、`0` で無効です。IPv6 は `limits.ipv6_prefix_len` 単位でまとめ、`autoban.exempt_cidrs` は除外します。圧縮前の推定バイト数が上限に達すると、新規接続と以降の要求を `DENIED_LOG_QUOTA` で拒否します。既存接続の HTTP 要求には 429 を返し、接続を閉じます。自動 BAN の違反回数には含めません。集計は `server.timezone` の午前0時と再起動時にリセットします。
- アクセスログの長い URL などは元のバイト数を付けて短縮します。同じ利用者・受付種別・理由で接続を繰り返し拒否した場合、初回を記録し、続く1分間の拒否をまとめます。統計にはすべての拒否を含めます。[ログの上限と接続拒否の集約](docs/LOGGING.md#ログの上限と接続拒否の集約)を参照してください。
- HTTP 転送で接続先のソケットを再利用する範囲は、利用者からの同じ TCP または QUIC 接続内に限ります。アイドル接続は合計4本、同一ホストに2本までで、保持時間は `limits.idle_timeout` と30秒の短い方です。
- HTTP/2 の受信バッファは接続ごとに512 KiB、ストリームごとに256 KiB、読み取りフレームは最大16 KiB です。QUIC の受信ウィンドウは接続ごとに初期512 KiB・最大1 MiB、ストリームごとに初期256 KiB・最大512 KiB です。
- 自動 BAN は最大10,000件です。上限時は期限の近い自動 BAN から入れ替えます。手動 BAN は対象外です。`autoban.state_file` を設定すると、自動 BAN の変更は約1秒ごとと正常停止時にまとめて保存し、手動での追加・解除は操作時に保存します。
- 接続と要求の頻度、同時接続数、送受信帯域を制限します。帯域は利用者単位と宛先単位で集計し、IPv6 はプレフィックス単位で計上します。HTTP/2 と HTTP/3 のストリーム数も制限します。
- 利用元、ドメイン、宛先 IP、ポートを検査します。DNS の応答 IP を検査し、その検査済み IP に接続します。ホスト自身と特殊用途 IP への転送を制限してください。公開運用では送信側ファイアウォールでも制限をかけます。
- QUIC Retry による送信元確認、ヘッダーと接続のタイムアウト、トンネルの最大継続時間、繰り返し違反への自動 BAN を使います。大量のトラフィックで回線が飽和するケースには上位回線側の対策が必要です。

## 運用と配布

- Linux はファイル記述子の上限を引き上げてください。systemd 例では `LimitNOFILE=1048576` を設定します。直接起動する場合は `ulimit -n` を確認し、期待する同時接続数に合わせます。
- 証跡の発信元を照合しやすくするため、可能な限り NAT を介さず運用してください。NAT を使う環境では外部向けの自身の IP を `server.self_addresses` に追加し、ポート変換の記録も保管してください。
- 証跡に使うサーバーは **NTP で常時時刻同期**し、同期状態とずれを監視してください。DNS には信頼できるローカルのキャッシュリゾルバーを使います。
- ログ保存先は1プロセスで使用し、空き容量と書き込みエラーを監視してください。Linux ではログ保存先の空き容量が20%未満になると警告、5%未満になるとエラーを運用ログに各レベルで1時間に1回まで記録します。停止には SIGTERM または Ctrl+C を使います。
- 日本で公開プロキシを運営する場合、提供形態によって **電気通信事業の届出**などが必要になることがあります。ログの保全・開示は通信の秘密に配慮し、捜査関係事項照会や令状などの法的手続に沿って判断してください。運用開始前や照会対応時は管轄の総合通信局や電気通信・個人情報に詳しい弁護士へ確認してください。 [電気通信事業法](https://laws.e-gov.go.jp/law/359AC0000000086) · [e-Gov の届出案内](https://shinsei.e-gov.go.jp/recept/procedure/lists/procedureInformation?gtaTetCd=145181GA00001) · [刑事訴訟法](https://laws.e-gov.go.jp/law/323AC0000000131)

### systemd（tar.gz・手動ビルドの場合）

.deb 版と RPM 版には専用のユニットが含まれます。以下は tar.gz または手動ビルドのバイナリ向けの手順です。

専用の `kproxy` ユーザーとグループを用意します。バイナリを `/usr/local/bin/kproxy`、設定を `/etc/kproxy/config.yaml` に配置し、必要な設定・証明書・鍵を `kproxy` から読み取れるようにします。設定例の相対パス `logs` と `bans.json` は作業ディレクトリの `/var/lib/kproxy` が基準です。.deb 版と同じ `/var/log/kproxy` を使う場合は [公開運用手順の tar.gz 用 drop-in](docs/DEPLOY.md#targz-を選んだ場合) を設定します。

```sh
sudo install -m 0644 deploy/kproxy.service /etc/systemd/system/kproxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now kproxy.service
```

### Docker

コンテナ内で HTTP を受けるには、コンテナ用 YAML の `listen.http` を `[":8080"]` に変更し、`acl.allow_client_cidrs` にコンテナから見える許可済みクライアントの範囲を指定してください。設定ファイルは UID 65532 から読み取り可能にし、ホスト側の状態ディレクトリは同 UID から書き込み可能にします。

```sh
docker build -t kproxy:local .
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --ulimit nofile=1048576:1048576 -p 127.0.0.1:8080:8080/tcp \
  --mount type=bind,src="$PWD/config.container.yaml",dst=/etc/kproxy/config.yaml,readonly \
  --mount type=bind,src="$PWD/kproxy-state",dst=/var/lib/kproxy \
  kproxy:local
```

有効にしたリスナーのポートだけを公開してください。TLS は PEM ファイルを読み取り専用でマウントし、HTTP/3 には UDP を指定します。ログ、BAN は書き込み可能な永続領域に置きます。複数インスタンスで同じログ・BAN ファイルを共有せず、インスタンスごとに状態領域を割り当ててください。

## コントリビュートと依存パッケージ方針

変更を提出する前に `go vet ./...`、`go test ./...`、`go mod verify` を実行してください。脆弱性の報告は [SECURITY.md](SECURITY.md) の手順に従ってください。

標準ライブラリで足りる場合は依存を追加しません。追加時は `golang.org/x/*` や quic-go など、広く利用され現在も保守されるモジュールを優先します。依存には最新の安定リリースを選び、プレリリースは採用しません。更新時は `go get -u ./...` と `go mod tidy` を実行し、Go 公式の `govulncheck` で到達可能な既知の脆弱性を確認します。CI の Actions はリリースの完全なコミット SHA に固定し、Go モジュールと Actions の更新は Renovate で確認します。

提供いただいた変更は Apache-2.0 で受け入れ、同じライセンスで配布します。CLA の締結は不要です。

## ライセンス

[Apache License 2.0](LICENSE)。第三者ライセンスの表示は [NOTICE](NOTICE) を参照してください。
