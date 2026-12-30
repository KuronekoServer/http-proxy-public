# kproxy v0.7.0 公開運用手順

Ubuntu 24.04 LTS の専用サーバーを使う例です。一般利用者に HTTPS プロキシを 8443/TCP、HTTP/3 プロキシを 8443/UDP で公開します。管理画面は 127.0.0.1:9090 に置き、SSH でアクセスします。コマンドは Bash 用です。例のホスト名、メールアドレス、利用方針の URL、検証端末の IP は実際の値に置き換えてください。

### AlmaLinux・Rocky Linux・RHEL 9 / 10 での違い

- 手順 3 では [README のダウンロードと検証](../README.md#ダウンロードと検証) で `format=rpm` を選び、検証した RPM を `sudo dnf install "./$asset"` で導入します。設定、ログ、状態の保存先と systemd ユニットは .deb と共通です。時刻同期には `chronyd.service` を使います。
- 443 など 1024 未満のポートで待ち受ける場合も、同梱ユニットは `kproxy` ユーザーに `CAP_NET_BIND_SERVICE` を与えます。root で起動したり、バイナリに `setcap` を実行したりする必要はありません。待受とファイアウォールの両方でポート番号を変更します。
- RPM は SELinux ポリシーを同梱しません。標準の targeted ポリシーで専用のドメイン遷移がない場合は `unconfined_service_t` が想定されます。[Red Hat の例](https://docs.redhat.com/documentation/red_hat_enterprise_linux/9/pdf/using_selinux/red_hat_enterprise_linux-9-using_selinux-en-us.pdf#page=76) を参考に、起動後に `ps -C kproxy -o label,user,comm` で実際のコンテキストを確認します。**Enforcing モードでの動作は未検証です。** 起動や通信に失敗したら `sudo ausearch -m AVC -ts recent` で拒否記録を確認します。

手順 6 で firewalld を使う場合は、下記の nftables 全体設定や `nftables.service` 用の drop-in は適用しません。コンソールと SSH セッションを確保し、公開側のゾーンを確認します。次は SSH が 22/TCP、公開側が `public` の例です。`--reload` で一時的な許可が失われるため、SSH を含む必要なルールが永続設定にあることを先に確認します。

```bash
sudo firewall-cmd --get-active-zones
zone=public
sudo firewall-cmd --zone="$zone" --list-all
sudo firewall-cmd --permanent --zone="$zone" --add-service=ssh
sudo firewall-cmd --permanent --zone="$zone" --add-port=8443/tcp
sudo firewall-cmd --permanent --zone="$zone" --add-port=8443/udp
sudo firewall-cmd --permanent --zone="$zone" --list-all
sudo firewall-cmd --reload
sudo firewall-cmd --zone="$zone" --list-all
```

別端末で SSH の再接続を試し、管理画面の 9090 を含め不要な受信許可が残っていないことを確認します。HTTP/3 を使わない場合は UDP の行を省きます。この例は受信ポートの許可だけです。手順 6 の送信元別レート制限と `kproxy` UID 専用の送信制限（応答・DNS の例外、内部宛ての拒否、外向き TCP 80/443 の限定）は再現できません。これらも必要な場合は nftables に管理を統一し、手順 6 のルールを実環境の DNS・SSH に合わせて検証します。[firewall-cmd の使い方](https://firewalld.org/documentation/utilities/firewall-cmd.html)

## 1. サーバーと DNS

- 小規模な試験公開は 2 vCPU、4 GiB RAM、40 GiB 程度の SSD を出発点にします。これは収容数の保証ではありません。TLS・QUIC の CPU 使用率、同時接続、回線の送受信、ログの実測量を見て増強します。ログ領域はピーク時の日次容量 × 保存日数に、監査ログ、調査用コピー、空き容量の余裕を足して確保します。
- 公開 IPv4 と IPv6 をサーバーのインターフェースへ直接割り当てます。プロバイダーの NAT、ロードバランサー、CDN で接続元や外向きの発信元が書き換わると、ログと通報の IP・ポートの照合に追加の記録が必要です。1:1 NAT が必要ならインターフェースに現れない自身の公開 IP をすべて `server.self_addresses` に追加して自己転送を防ぎ、外向きの変換前後の IP・ポートと時刻を照合できる記録も確保します。
- `server.visible_hostname` に使う名前の A・AAAA レコードを公開 IP へ向けます。DNS サービスの HTTP プロキシ機能は使わず、DNS のみで公開します。IPv6 の到達性が確認できてから AAAA を公開します。各 IP の PTR はアドレス提供元で同じプロキシ名に設定し、その名前が同じ IP に正引きできることを確認します。PTR と固定 IP は、通報を受けたときに当該ホストを照合する手掛かりになります。
- `abuse@` や `mirrors@` などの通報窓口を実際に受信できるようにして、外部から試験送信します。監視担当者、代理担当者、緊急時のプロバイダー連絡先を決めます。ホスティング契約で公開フォワードプロキシを運用できることと、上流 DDoS 緩和の適用範囲、発動条件、緊急連絡方法を確認します。

```bash
sudo apt update
sudo apt install ca-certificates curl bind9-dnsutils openssl
proxy_host=proxy.example.com
dig +short A "$proxy_host"
dig +short AAAA "$proxy_host"
dig +short -x 192.0.2.10
dig +short -x 2001:db8::10
ip -br address
```

## 2. 日本で運用する場合の確認事項

- **電気通信事業の届出要否**。誰に何を提供するか、設備の設置状況、運用主体を整理し、届出、登録、適用除外のどれに該当するかを公開前に管轄の総合通信局や専門家へ確認します。[電気通信事業法](https://laws.e-gov.go.jp/law/359AC0000000086) · [e-Gov の届出・相談窓口案内](https://shinsei.e-gov.go.jp/recept/procedure/lists/procedureInformation?gtaTetCd=145181GA00001)
- **利用規約・プライバシーポリシー・ログ保存期間の公開**。禁止行為、記録する項目と目的、保存する日数と保全時の扱い、開示手続、運営者と問い合わせ先を確認します。公開内容を本体、監査ログ、別ホストの保存設定に合わせます。
- **捜査関係事項照会・令状への対応手順と窓口**。受付担当、発信元・書類・法的根拠・対象範囲・期限を確認する手順、判断と承認の責任者、原本の保全、提出経路と受領記録を決めます。照会と令状は書類ごとに確認し、開示可否と範囲を判断します。[刑事訴訟法](https://laws.e-gov.go.jp/law/323AC0000000131)
- **通信の秘密**。通信内容や通信の存在・相手先などを扱う場面を洗い出し、収集を必要な項目に絞ります。閲覧・抽出・保全・提供に関与する担当者と権限を限定し、具体的な法の適用は専門家へ確認します。[電気通信事業法第4条](https://laws.e-gov.go.jp/law/359AC0000000086)

## 3. GitHub Release からインストール

AlmaLinux・Rocky Linux・RHEL 9 / 10 では [署名付き DNF リポジトリの導入手順](../README.md#dnf-でインストールrhel-系) を利用できます。

以下の手順で [GitHub Releases](https://github.com/KuronekoServer/kproxy/releases) から `v0.7.0` をインストールします。Ubuntu では .deb を選ぶと専用ユーザー、systemd ユニット、設定と保存先が用意されます。Debian は Ubuntu PPA を追加せず、同じアーキテクチャの Release .deb が対象環境でインストールできることを試験機で確認するか、tar.gz を使います。Release の .deb は Ubuntu 24.04 のランナーでビルドされます。

`gh attestation verify` を備えた最新版の GitHub CLI を導入し、一般ユーザーで GitHub に認証します。ディストリビューションの `gh` が古い場合は公式 Linux インストール手順を使います。SHA-256 でダウンロード内容を照合し、ビルド証明で配布元リポジトリ、ワークフロー、タグを照合します。両方の検証に成功してからインストールします。[GitHub CLI の Linux インストール](https://github.com/cli/cli/blob/trunk/docs/install_linux.md#debian) · [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify)

```bash
gh auth status || gh auth login --hostname github.com --web

(
  set -euo pipefail
  repo=KuronekoServer/kproxy
  ver=0.7.0
  format=deb                   # tar.gz を使う場合は tar
  case "$(dpkg --print-architecture)" in
    amd64) arch=amd64 ;;
    arm64) arch=arm64 ;;
    *) echo 'amd64 / arm64 のみ対応' >&2; exit 1 ;;
  esac
  case "$format" in
    deb) asset="kproxy_${ver}-1_${arch}.deb" ;;
    tar) asset="kproxy_${ver}_linux_${arch}.tar.gz" ;;
  esac
  cd "$(mktemp -d)"
  gh release download "v$ver" --repo "$repo" --pattern SHA256SUMS --pattern "$asset"
  for file in SHA256SUMS "$asset"; do
    gh attestation verify "$file" --repo "$repo" --source-ref "refs/tags/v$ver" \
      --signer-workflow "$repo/.github/workflows/release.yml"
  done
  awk -v asset="$asset" '$2 == asset { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS \
    | sha256sum --check --strict
  if [[ $format == deb ]]; then
    # 空の作業ディレクトリには検証済みの .deb が 1 個だけある
    chmod 0755 .
    chmod 0644 "$asset"
    sudo apt install ./kproxy_*.deb
    /usr/bin/kproxy version
  else
    tar -xzf "$asset"
    printf '次の tar.gz 用の手順を実行するディレクトリ: %s\n' "$PWD"
  fi
)
```

.deb の初回導入後は `systemctl status kproxy` で無効・停止状態を確認します。APT は以降の GitHub Release を自動で取得しません。Ubuntu PPA は公開準備中です。公開後は告知された所有者・PPA 名を [README の手順](../README.md#aptでインストール-ubuntu-ppa) に使います。同じ upstream 版の PPA に自動移行しない理由は [配布ガイド](PACKAGING.md#github-releases) を参照してください。

### tar.gz を選んだ場合

上で表示された展開先に移動して実行します。tar.gz 用ユニットは `/usr/local/bin/kproxy` を起動し、`/var/lib/kproxy` を作業ディレクトリにします。この手順では drop-in で `LogsDirectory` を指定し、ユニットの `ProtectSystem=strict` 下でも .deb と同じ `/var/log/kproxy` に書き込めるようにします。

```bash
sudo apt install adduser tzdata
getent passwd kproxy >/dev/null || \
  sudo adduser --system --group --home /var/lib/kproxy --no-create-home kproxy
sudo install -d -o root -g kproxy -m 0750 /etc/kproxy
sudo install -d -o kproxy -g kproxy -m 0750 /var/lib/kproxy /var/log/kproxy
sudo install -m 0755 kproxy /usr/local/bin/kproxy
sudo test -e /etc/kproxy/config.yaml || \
  sudo install -o root -g kproxy -m 0640 config.example.yaml /etc/kproxy/config.yaml
sudo install -m 0644 deploy/kproxy.service /etc/systemd/system/kproxy.service
sudo install -d -m 0755 /etc/systemd/system/kproxy.service.d
sudo tee /etc/systemd/system/kproxy.service.d/logs.conf >/dev/null <<'EOF'
[Service]
LogsDirectory=kproxy
LogsDirectoryMode=0750
EOF
sudo systemctl daemon-reload
/usr/local/bin/kproxy version
```

## 4. 本番用の設定

まずダッシュボード用パスワードを対話で入力し、出力された bcrypt ハッシュを控えます。パスワードをコマンドラインや履歴に置く必要はありません。設定ファイルと証明書の書き換え権限は root に、サービスには読み取り権限だけを与えます。

```bash
kproxy hash-password
sudo chown root:kproxy /etc/kproxy /etc/kproxy/config.yaml
sudo chmod 0750 /etc/kproxy
sudo chmod 0640 /etc/kproxy/config.yaml
sudoedit /etc/kproxy/config.yaml
```

次の内容でファイル全体を置き換え、運営情報、`password_hash`、試験端末の公開 IPv4・IPv6 を差し替えます。最初は試験端末だけを許可し、公開前チェックの最後で `acl.allow_client_cidrs: []` に切り替えます。

```yaml
server:
  visible_hostname: proxy.example.com
  service_name: Example Proxy
  service_description: このサーバーは公開プロキシです。
  operator_name: Example Operator
  abuse_contact: abuse@example.com
  terms_url: https://example.com/terms
  privacy_url: https://example.com/privacy
  suppress_version: true
  via: true
  forwarded_for: "delete"
  timezone: Asia/Tokyo
  self_addresses: []

listen:
  http: []
  https: [":8443"]
  http3: [":8443"]
  socks5: []
  socks5_tls: []

tls:
  cert_file: /etc/kproxy/cert.pem
  key_file: /etc/kproxy/key.pem

limits:
  max_connections: 1000
  per_ip_max_connections: 24
  per_ip_conn_rate: 5
  per_ip_conn_burst: 15
  per_ip_request_rate: 20
  per_ip_request_burst: 60
  per_ip_bandwidth: 1MB
  per_dest_max_connections: 32
  per_dest_conn_rate: 10
  per_dest_conn_burst: 30
  per_dest_bandwidth: 4MB
  ipv6_prefix_len: 64
  header_timeout: 10s
  idle_timeout: 60s
  connect_timeout: 10s
  tunnel_idle_timeout: 2m
  max_tunnel_duration: 1h
  max_header_bytes: 32768
  max_concurrent_streams: 32
  quic_retry: true

acl:
  allowed_ports: [80, 443]
  connect_ports: [443]
  deny_private_destinations: true
  allow_client_cidrs: ["198.51.100.8/32", "2001:db8:100::8/128"]
  deny_client_cidrs: []
  deny_dest_cidrs: []
  deny_domains: []
  deny_domains_file: ""

socks5:
  allowed_ports: [80, 443]

autoban:
  enabled: true
  violations: 100
  window: 1m
  trap_domains: []
  login_paths: [wp-login.php, xmlrpc.php]
  login_attempts: 30
  login_window: 10m
  dest_attempts: 300
  dest_window: 1m
  scan_failures: 100
  scan_window: 10m
  ban_duration: 1h
  max_ban_duration: 168h
  state_file: /var/lib/kproxy/bans.json
  exempt_cidrs: []

consent:
  enabled: false
  duration: 24h
  terms_version: ""
  difficulty: 18
  state_file: /var/lib/kproxy/consents.json
  exempt_cidrs: []

log:
  dir: /var/log/kproxy
  retention_days: 180
  compress: true
  hash_chain: true
  strip_query: true
  log_user_agent: false
  buffer_size: 65536
  level: info

dashboard:
  enabled: true
  listen: "127.0.0.1:9090"
  tls: false
  username: admin
  password_hash: '生成した bcrypt ハッシュを貼る'
  allowed_cidrs: ["127.0.0.1/32"]
```

- **案内ページ**。`service_name` と `service_description` に、制御文字を含まない UTF-8 テキストをそれぞれ100文字、500文字以内で設定します。空欄の場合はページの表示言語に応じた既定の名前と説明を表示します。`operator_name` と `abuse_contact` を通報先として掲載します。`terms_url` と `privacy_url` で設定した利用規約とプライバシーポリシーのリンクは、案内ページのアクセスログの説明の直下とエラーページに表示します。`terms_url` が空欄の場合は旧設定名の `policy_url` を使用します。3つの URL 設定には、ホスト名を含みユーザー情報を含まない HTTP(S) URL を指定します。案内ページにはループバック以外の有効な接続方式とポート、`log.retention_days` が正の場合はログの保存日数を表示します。表示言語は `Accept-Language` で選び、既定は日本語です。案内ページのリンクから日英を切り替えられます。
- **バージョン表示とヘッダー**。`suppress_version` は案内・応答から製品バージョンを隠します。通常の HTTP 転送では `via: true` が要求と応答にプロキシ名を付加し、経路の特定やループの診断に役立ちます。`forwarded_for: "delete"` は利用者 IP と持ち込まれた X-Forwarded-For の転送を抑えます。宛先で利用元を把握する必要がある場合、`"on"` は受信した一覧に接続元 IP を追加します。`"off"` は末尾に `unknown` を追加し、`"transparent"` は受信値を維持します。後者2つも受信済みの値を渡すため、公開前に開示方針を確認します。いずれもプロキシ内のアクセスログは実際のソケットから利用元を取得します。CONNECT トンネル内部へのヘッダー追加は行いません。
- **公開ポート**。`https` は TLS 上の HTTP/1.1・HTTP/2、`http3` は QUIC 上の HTTP/3 です。同じ番号でも TCP と UDP を別々に開けます。互換性のために平文 HTTP が必要なら `http: [":8080"]`、平文 SOCKS5 が必要なら `socks5: [":1080"]` を追加します。平文ではプロキシまでの接続先情報などが経路上から読めます。SOCKS5 を TLS で保護できる端末には `socks5_tls: [":1081"]` を使えます。SOCKS5 は認証なしの TCP CONNECT のみです。HTTP/3 の CONNECT-UDP も未対応です。HTTP/3 を使わない場合は `http3: []` にし、UDP も閉じます。既定の HTTP 待受を残さないため `http: []` は明示します。
- **負荷上限**。この例の値は小規模公開の初期値です。全体の受付接続数と同時 HTTP 要求数にそれぞれ上限を置きます。利用者ごとの同時数、秒間接続・要求、バースト、上下合計帯域を制限し、共用 NAT の誤制限を監視します。宛先の同時数、レート、帯域も絞り、複数利用者から同じ宛先への集中を抑えます。HTTP の再利用要求も宛先レートに算入されます。利用者の IPv6 は `ipv6_prefix_len`、宛先の IPv6 は固定の /64 で集計します。`MB` は 1024 の累乗のバイト単位です。短いヘッダー・接続タイムアウトと、無通信・総継続時間・ストリーム数の上限により、低速接続や長時間の占有を抑えます。QUIC Retry は送信元アドレスを検証します。
- **ACL**。HTTP 転送と CONNECT の既定値はどちらも `["1-24", "26-65535"]`（25 番以外）です。SOCKS5 の既定値は `[80, 443]` です。各リストには `[80, 443, "8000-8099"]` のように単一ポートと両端を含む範囲を指定できます。CONNECT はトンネル内のプロトコルを識別しないため、この公開運用例では HTTP 転送を 80・443 番、CONNECT を 443 番に絞り、手順 6 の送信側ファイアウォールでも制限します。`deny_private_destinations` はローカル・プライベート・特殊用途宛先を防ぎます。社内で使う公開アドレスなどは `deny_dest_cidrs` に、悪用が確認された接続元は `deny_client_cidrs` に追加します。`deny_domains` はサブドメインにも適用され、追加ファイルを使う場合は `deny_domains_file: /etc/kproxy/deny-domains.txt` のように絶対パスを指定し、1行1ドメインで管理します。宛先 IP の直接指定にも対処が必要な場合は IP の拒否リストと併用します。
- **自動 BAN**。`autoban.enabled: true` のとき、IPv4 は IP、IPv6 は `ipv6_prefix_len` 単位で数えます。`exempt_cidrs` は集計と自動 BAN の対象外です。利用者単位の制限も外れるため、広い範囲を指定せず、空のまま始めます。
  - この例では、従来の対象違反が1分間に100回に達すると BAN します。以下の条件はそれぞれ独立して判定します。追加の回数設定は省略または `0` で無効です。
  - `trap_domains` に指定したドメインとそのサブドメインへの要求を拒否し、1回で BAN します。`deny_domains` と同じ書き方です。免除した利用者の要求も拒否します。
  - `login_window` の10分間に、HTTP 転送（`https://` の URL をプロキシに直接渡す要求を含む）で `login_paths` に該当する要求が `login_attempts` の30回に達すると BAN します。パスの最後の区切り以降を大文字・小文字を区別せずに照合し、メソッドや宛先を問わず合算します。クエリは含めません。CONNECT や SOCKS5 のトンネル内のパスは確認できません。
  - `dest_window` の1分間に、同じ利用者から同じホスト・ポートへの試行が `dest_attempts` の300回に達すると BAN します。HTTP 転送（接続の再利用を含む）、CONNECT、SOCKS5 CONNECT を合算します。他の利用者の試行は含めません。利用者ごとに最大16宛先を保持し、入れ替えた宛先は数え直します。
  - `scan_window` の10分間に、失敗したホスト・ポートの組み合わせが `scan_failures` の100件に達すると BAN します（設定上限は1,024件）。名前解決や接続の失敗、接続待ちの時間切れ、ポートや宛先 IP の拒否が対象です。同じ宛先での再試行は1件です。利用者の切断、宛先ごとの負荷制限、接続成立後の通信エラーは含めません。
  - 初回は `ban_duration` の1時間です。期限切れ後に再発すると4時間、16時間、64時間と延び、`max_ban_duration` の168時間で止まります。期限切れから168時間たつか、手動で解除すると初回に戻ります。`max_ban_duration` の省略または `0` で延長なし、`ban_duration: 0` で無期限です。
  - 自動・手動 BAN と再発判定用の履歴は `state_file` に保存します。期限切れの履歴は利用を妨げず、管理画面の BAN 一覧にも表示しません。自動 BAN は履歴を含めて最大10,000件で、履歴から先に入れ替えます。
- **ログ**。180日は設定例の初期値です。公開する保存期間と容量の見積もりに合わせます。`0` はアクセスログの自動削除を無効にします。URL クエリを削り、User-Agent を記録しない構成で始めます。日次アクセスログをハッシュ付きで残し、管理監査ログは別途保管します。
- **ログの圧縮**。`log.compress` の既定値は `false` です。この例では `true` にして、最新日を除く確定済みの JSONL を gzip で圧縮します。起動時に残っていた分も順次圧縮します。マニフェストは圧縮前の内容を照合するためにそのまま残します。無効に戻しても圧縮済みのログを読み取れ、保存期間を過ぎると両形式とも削除されます。[圧縮と検証の手順](LOGGING.md#日次ファイルの圧縮)
- **管理画面**。HTTP Basic 認証とループバックの接続元 ACL を設定します。平文 HTTP はサーバー内のループバックだけで使い、管理端末との間は SSH で暗号化します。設定や拒否リストの変更は `sudo systemctl restart kproxy` で反映します。

合成データでの測定では、アクセスログは1件約650バイトで、gzip 圧縮後は約5分の1でした。1日10万件を365日分保存する場合、圧縮分だけで約4.7 GB が目安です。これは概算なので、試験運用で測った件数・日次容量・圧縮率に置き換え、最新日の未圧縮分、圧縮中の一時ファイル、OS や監査ログの分も確保します。

`limits.per_ip_log_per_day` は、利用者ごとに1日に書き込むアクセスログのバイト数の上限です。既定値は `128MB` で、上限に達した利用者からの要求は `server.timezone` で翌日になるまで拒否します。ログ保存先の空き容量が20%未満になると運用ログに警告を出し、5%未満ではエラーとして記録します。ディスクが満杯でアクセスログを書けなくなると、新規受付を停止します。

### プロキシ経由で案内ページを開く

証明書と秘密鍵を設定すると、プロキシを使ったまま `https://proxy.example.com/` を開けます。ホスト名は `server.visible_hostname` に置き換えてください。HTTP・HTTPS・HTTP/3 の CONNECT と SOCKS5 では、自身のホスト名または IP アドレスの 443 番と `listen.https` の待受ポートで、TLS 上の HTTP/1.1 に応答します。SOCKS5 では 80 番と `listen.http` の待受ポートでも平文の HTTP に応答します。

これらの宛先は許可ポートに追加する必要はありません。プロセス内で案内ページ、`/robots.txt`、`/.well-known/security.txt` を返し、同意を求める設定では `POST /consent` も受け付けます。外部への転送や再度の CONNECT はできません。ほかのポートへの自己接続は引き続き `DENIED_LOOP` で拒否します。

### 利用前に規約への同意を求める

`consent.enabled: true` にすると、公開プロキシを見つけてすぐに使い始めるプログラムからの通信を減らせます。既定では無効です。同意の操作や計算は、意図してプログラムを作れば自動化できます。本人確認には使えません。

1. `server.terms_url` と `server.privacy_url` を設定します。この2つの URL のホストとそのサブドメインだけは、規約を読めるように、同意前でもプロキシ経由で開けます（80番と443番）。
2. 証明書と秘密鍵を設定し、プロキシを設定済みのブラウザーで `https://proxy.example.com/` を開きます。証明書を使わない場合は `listen.http` が必要です。その場合は `http://proxy.example.com/` を開きます。
3. 表示された接続元 IP と、利用規約・プライバシーポリシーを確認し、同意のチェックを入れて「同意して利用を開始」を押します。チェックのない送信は受け付けません。ブラウザーの JavaScript が計算を終えると、案内ページに同意の有効期限が表示されます。計算に使うデータは発行から10分間有効です。`difficulty` は SHA-256 の先頭に必要なゼロビット数で、0～24 の範囲で指定します。既定は18です。

同意は IPv4 では IP アドレス、IPv6 では `limits.ipv6_prefix_len`（既定 /64）単位です。同じ接続元を使う全員に適用されます。IPv4 と IPv6 は別々に登録します。`duration`（既定24時間）が過ぎると次の要求から再同意が必要です。接続中のトンネルはそのまま使えます。手動・自動のどちらの BAN でも対象の同意を取り消します。`consent.exempt_cidrs` は同意だけを免除します。`autoban.exempt_cidrs` の接続元も同意は不要です。

`terms_version` には半角英数字と `.`、`_`、`-` を使って32文字以内で規約の版を指定します。空文字も使えます。規約を改定したら版を変更して再起動すると、以前の同意は無効になります。`state_file`（既定 `consents.json`）は BAN とは別のファイルにし、接続元 IP を含むため読み取りを制限します。空文字ならメモリーだけに保持します。上限は10万件で、期限の早いものから入れ替えます。

有効期間を7日間にする場合は、既存の `consent` 内を `duration: 168h` に変更し、設定を検証して再起動します。変更は次の同意から適用され、保存済みの同意は元の期限まで有効です。利用のたびに延長されることはありません。

#### 未同意で別のサイトを開いたとき

ブラウザーで `http://` のページを開くと、平文プロキシでは直接、TLS プロキシでは認証欄への入力後に案内ページへ移動します（302）。案内先には `server.visible_hostname` と待受ポートを使います。たとえば HTTPS の待受が 26024 番なら `https://proxy.example.com:26024/` です。証明書がある場合は HTTPS を優先します。ブラウザーが自動的に HTTPS に切り替える場合は、次の CONNECT の扱いになります。

HTTPS の CONNECT では、Chromium は拒否応答の HTML やリダイレクトを表示しません。自動で案内を開くには、プロキシを設定したブラウザーに[同意画面を開く拡張機能](../tools/consent-extension/README.md)を追加します。拡張機能を使わない場合や SOCKS5 の場合は、最初に案内ページを開いてください。同じ接続元で同意が有効な間は再度開く必要はありません。

SOCKS5 には応答番号 2 を返します。宛先の名前解決や接続は行いません。接続数や要求数などの上限は適用しますが、同意前の再試行を自動 BAN の違反回数に含めません。

HTTP の 302 で移動し、元の URL が2,048バイト以内でユーザー情報を含まない場合は、同意後に案内ページで元のサイトへのリンクを表示し、1秒後に自動で戻ります。署名付きの復帰トークンは発行から1時間、同じ接続元で有効です。

#### 同意前のプロキシ認証と免除設定

`consent.enabled: true` にすると、HTTPS または HTTP/3 **プロキシへの接続**で未同意の利用者に認証画面を表示します。判定に使うのはプロキシまでの暗号化です。平文の HTTP プロキシを経由して HTTPS サイトを開く場合には認証を求めません。

| 未同意の要求 | HTTPS・HTTP/3 プロキシ | HTTP プロキシ |
| --- | --- | --- |
| HTTP ページの表示（GET） | 407、認証情報付きの再要求に 302 | 直接 302 |
| HTTPS サイトへの CONNECT | 407、認証情報付きの再要求に 302 | 403 |
| POST や API 呼び出しなど | 403 | 403 |

`consent.exempt_cidrs` と `autoban.exempt_cidrs` に該当する接続元、および同意済みの利用者には認証画面も同意画面も出ません。`acl.allow_client_cidrs` は接続を許可する範囲で、同意の免除には使いません。接続先の ACL と手動 BAN は引き続き適用します。SOCKS5 の動作は変わりません。

**利用者には実際のユーザー名やパスワードを入力しないよう事前に案内してください。** 認証欄はアカウントの照合には使いません。入力値はアクセスログに記録せず、転送先にも送りません。入力だけで通信は許可されません。ブラウザーが入力内容を記憶すると、次回は認証画面が省略される場合があります。

Chrome で HTTP ページから試す場合は、両方の欄に `dummy` と入力すると同意ページに移動します。HTTPS サイトへの CONNECT では、302 がブラウザーの接続エラーになります。認証をキャンセルした場合も自動転送されません。プロキシの案内ページを直接開いて同意した後、元のタブを再読み込みしてください。

### 利用を制限した接続元への案内

BAN または接続元の ACL で拒否した場合、`http` と `https` の待受では 403 を返します。理由の区分、解除予定（`server.timezone`）または期限なしの表示、接続元 IP、`server.abuse_contact` を掲載します。期限があれば `Retry-After` でも知らせます。判定のしきい値、該当する CIDR や禁止ドメイン、手動 BAN のメモは表示しません。

ブラウザーでは `http://` のサイトを開くか、プロキシの待受アドレスを直接開くと案内を確認できます。`https://` のサイトへの CONNECT にも 403 を返しますが、ブラウザーは通常、この応答の本文を表示しません。接続先との TLS 通信は傍受しません。

受付時の案内は通常の接続枠とは別に、全体で同時に64件、利用者ごとに同時に1件、開始間隔は2秒以上に制限します。TLS の接続処理を含めて最長5秒、要求ヘッダーは最大8 KiB で、本文を読まずに1回だけ応答して切断します。上限を超えた場合や SOCKS5・HTTP/3 の受付時には案内せずに切断します。

## 5. Let's Encrypt 証明書

80/TCP を開けずに自動更新できる DNS-01 を使います。以下は DNS を Cloudflare で管理している場合の Certbot プラグインの例です。他社 DNS ではその DNS に対応するプラグインと最小権限の資格情報を使います。Cloudflare API トークンは対象ゾーンだけに DNS 編集権限を付与します。DNS トークンと Certbot の鍵は root の管理下に保ち、サービスには配備した鍵の読み取り権限だけを与えます。Ubuntu で APT がこのプラグインを見つけられない場合は、公式の Universe コンポーネントを有効にします。[Ubuntu のプラグインパッケージ](https://packages.ubuntu.com/noble/python3-certbot-dns-cloudflare) · [Certbot の更新手順](https://eff-certbot.readthedocs.io/en/latest/using.html#renewing-certificates) · [Cloudflare DNS プラグイン](https://certbot-dns-cloudflare.readthedocs.io/en/stable/)

```bash
sudo apt install certbot python3-certbot-dns-cloudflare
sudo install -d -m 0700 /etc/letsencrypt/credentials
sudo touch /etc/letsencrypt/credentials/kproxy.ini
sudo chmod 0600 /etc/letsencrypt/credentials/kproxy.ini
sudoedit /etc/letsencrypt/credentials/kproxy.ini
```

`kproxy.ini` に `dns_cloudflare_api_token =` に続けてトークンを1行で設定します。次に証明書を発行します。

```bash
proxy_host=proxy.example.com
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /etc/letsencrypt/credentials/kproxy.ini \
  --cert-name "$proxy_host" -d "$proxy_host" --email abuse@example.com --agree-tos --non-interactive
```

更新成功時にだけ動く deploy hook を設置します。下の `proxy.example.com` は同じ証明書名に差し替えます。一時ファイルを同じファイルシステム上に作り、鍵、証明書の順に置き換えます。証明書が最後に更新されるので、稼働中のプロセスは新しい鍵の準備後に証明書の変更を検出します。

```bash
sudo install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
sudo tee /etc/letsencrypt/renewal-hooks/deploy/50-kproxy >/dev/null <<'EOF'
#!/bin/sh
set -eu
[ "${RENEWED_LINEAGE:-}" = /etc/letsencrypt/live/proxy.example.com ] || exit 0
tmp=$(mktemp -d /etc/kproxy/.tls.XXXXXXXX)
trap 'rm -f -- "$tmp/key.pem" "$tmp/cert.pem"; rmdir -- "$tmp"' EXIT
install -o root -g kproxy -m 0640 "$RENEWED_LINEAGE/privkey.pem" "$tmp/key.pem"
install -o root -g kproxy -m 0644 "$RENEWED_LINEAGE/fullchain.pem" "$tmp/cert.pem"
mv -f -- "$tmp/key.pem" /etc/kproxy/key.pem
mv -f -- "$tmp/cert.pem" /etc/kproxy/cert.pem
EOF
sudo chmod 0750 /etc/letsencrypt/renewal-hooks/deploy/50-kproxy
sudo env RENEWED_LINEAGE="/etc/letsencrypt/live/$proxy_host" \
  /etc/letsencrypt/renewal-hooks/deploy/50-kproxy
sudo -u kproxy test -r /etc/kproxy/key.pem && sudo -u kproxy test -r /etc/kproxy/cert.pem
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
systemctl list-timers certbot.timer
```

kproxy は初回起動時に証明書と鍵を読み、新しい TLS ハンドシェイクの際に前回の確認から1分を超えていれば `cert_file` の更新時刻を確認します。更新時刻が変わると証明書と鍵を再読込し、読込失敗時は古い組を維持します。鍵だけの差し替えでは検出されません。更新後は外部から新規接続し、ジャーナルの `certificate reloaded` と公開証明書の期限を確認します。`renew --dry-run` は DNS-01 の更新試験です。上の hook の手動実行で配備を別途試験します。

## 6. ファイアウォール

下記は専用の新規ホスト向けの nftables 全体設定です。`flush ruleset` を含むので、UFW、Docker、既存の nftables ルールがあるホストでは必要な既存ルールと統合してください。SSH が 22/TCP 以外なら先に変更し、プロバイダーのコンソールと既存 SSH セッションを確保して作業します。プロバイダー側のファイアウォールも 8443/TCP、8443/UDP、SSH に合わせ、SSH は可能なら管理元 IP に絞ります。ICMP/ICMPv6 は PMTU 探索・IPv6 近隣探索などに必要です。DHCP の受信ルールは該当するアドレス設定を使うホストに残します。

```bash
sudo apt install nftables
sudo nft list ruleset
cat /etc/resolv.conf
sudo cp -a /etc/nftables.conf /etc/nftables.conf.before-kproxy
sudoedit /etc/nftables.conf
```

次の設定の DNS 例外はローカルのキャッシュリゾルバー用です。Ubuntu の systemd-resolved のスタブは通常 `127.0.0.53` です。Debian などで `/etc/resolv.conf` が別のリゾルバーを指す場合はローカルリゾルバーを用意するか、指定したリゾルバーの実 IP への TCP・UDP 53 だけを `kproxy_output` の DNS 例外として追加します。これにより名前解決は維持しつつ、その他の UDP や内部サービスへの新規接続を制限できます。DNS にプライベート IP を使うなら例外を拒否ルールの前に置きます。

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet kproxy_filter {
    set tcp_rate_v4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65536
        timeout 1m
    }
    set tcp_rate_v6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65536
        timeout 1m
    }
    set udp_rate_v4 {
        type ipv4_addr
        flags dynamic,timeout
        size 65536
        timeout 1m
    }
    set udp_rate_v6 {
        type ipv6_addr
        flags dynamic,timeout
        size 65536
        timeout 1m
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state invalid drop
        ct state established,related accept
        ip protocol icmp accept
        meta l4proto ipv6-icmp accept
        ip protocol udp udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
        tcp dport 22 accept

        ct state new tcp dport 8443 tcp flags & (fin | syn | rst | ack) == syn update @tcp_rate_v4 { ip saddr limit rate over 20/second burst 60 packets } counter drop
        ct state new tcp dport 8443 tcp flags & (fin | syn | rst | ack) == syn update @tcp_rate_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 20/second burst 60 packets } counter drop
        ct state new udp dport 8443 update @udp_rate_v4 { ip saddr limit rate over 40/second burst 120 packets } counter drop
        ct state new udp dport 8443 update @udp_rate_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 40/second burst 120 packets } counter drop
        tcp dport 8443 accept
        udp dport 8443 accept
    }

    chain output {
        type filter hook output priority filter; policy accept;
        meta skuid "kproxy" jump kproxy_output
    }

    chain kproxy_output {
        ct direction reply ct state established accept
        ip daddr { 127.0.0.1, 127.0.0.53 } udp dport 53 accept
        ip daddr { 127.0.0.1, 127.0.0.53 } tcp dport 53 accept
        ip6 daddr ::1 udp dport 53 accept
        ip6 daddr ::1 tcp dport 53 accept
        tcp dport { 25, 465, 587 } counter drop
        fib daddr type local counter drop
        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } counter drop
        ip6 daddr != 2000::/3 counter drop
        ip6 daddr { 2001::/23, 2001:db8::/32, 2002::/16 } counter drop
        tcp dport { 80, 443 } accept
        counter drop
    }
}
```

出力制限は `kproxy` UID のソケットにだけ適用します。先頭の応答方向ルールは、着信した TCP・QUIC 接続への返信を許可します。その後、プロキシ自身の外向き通信は DNS の例外と公開宛先の TCP 80/443 に限定します。プロバイダー内部で使う公開アドレスがあれば該当 CIDR も拒否します。SMTP の明示的な拒否とカウンターは、意図しない試行の把握にも使います。ACL と許可ポートの両方を見直してから拡張してください。

入力側のレートは IPv4 アドレス単位、IPv6 は /64 単位です。単一の送信元が他の利用者の枠を使い切らないよう、ホスト全体で共有するレート上限は設けません。各セットは最大65,536件で、対象パケットが1分間届かない要素は期限切れになります。セットが満杯で新しい送信元を登録できない場合は、そのパケットを後続の許可ルールに通し、kproxy 側の制限を適用します。

TCP は新規 SYN、UDP は conntrack 上の新規パケットを数えるため、QUIC の実際の接続数とは一致しません。平文 HTTP や SOCKS5 を追加する場合は、TCP のレート制限行と許可行の `tcp dport 8443` を同じポート集合（例 `tcp dport { 8443, 1081 }`）に変更します。管理画面の 9090 は開けません。ホスト側で破棄しても上流回線の飽和は防げないため、大量トラフィックは提供元の緩和策も使います。

```bash
sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf
sudo nft list table inet kproxy_filter
# ここで別端末から SSH で再接続できることを確認
sudo systemctl enable --now nftables.service
sudo install -d -m 0755 /etc/systemd/system/kproxy.service.d
sudo tee /etc/systemd/system/kproxy.service.d/firewall.conf >/dev/null <<'EOF'
[Unit]
Requires=nftables.service
After=nftables.service
EOF
sudo systemctl daemon-reload
```

drop-in により、再起動時も nftables のロードが成功してから kproxy が起動します。検証後、障害時の復帰にはプロバイダーのコンソールから保存した設定を確認して読み戻します。既定の nftables サービスは起動時に `/etc/nftables.conf` を読みます。[nftables マニュアル](https://www.netfilter.org/projects/nftables/manpage.html)

## 7. 時刻同期と OS の調整

証跡として使うサーバーでは常時の NTP 同期を必須とします。既存の NTP デーモンがある場合は chrony と二重に動かさず、どちらか一方を使います。chrony の例では同期先が選ばれていること（`sources` の `^*` など）、`tracking` の `Leap status` が `Normal` であること、時刻差が運用上の許容範囲内であることを確認します。同期状態と差を監視に加え、異常期間を記録します。初回同期が完了してからサービスを開始します。サーバー OS の時刻表示と `server.timezone` は独立しており、この例のログは JST で区切ります。[chronyc マニュアル](https://chrony-project.org/doc/4.6/chronyc.html)

```bash
sudo apt install chrony
sudo systemctl enable --now chrony.service
chronyc sources -v
chronyc tracking
```

同時接続数を引き上げる前に、現在値と負荷時のカウンターを確認します。両方の同梱ユニットに `LimitNOFILE=1048576` があります。プロキシは受付と外向きの両ソケットを使うため、稼働後に実 FD 数も観測します。

```bash
sysctl net.core.somaxconn net.ipv4.tcp_tw_reuse net.ipv4.ip_local_port_range
sysctl net.ipv4.ip_local_reserved_ports net.core.rmem_max net.core.wmem_max
ss -s
nstat -az TcpExtListenOverflows TcpExtListenDrops UdpRcvbufErrors UdpSndbufErrors
# conntrack を使う場合（この nftables 例を含む）
sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max
```

- `somaxconn` は受付待ち行列の上限です。高負荷時に待ち行列のあふれが増え、CPU に余裕があるなら、現在値より大きい値を試します（例 `net.core.somaxconn = 4096`）。
- `ip_local_port_range` は外向きソケットの一時ポート範囲です。ポート枯渇が観測される場合は、既存の予約とサービス用ポートを確認して広げます（例 `net.ipv4.ip_local_port_range = 10000 65535`）。`tcp_tw_reuse` は TIME-WAIT の再利用条件を変えるため、通常はカーネルの既定値を維持します。Linux の `2` はループバックのみです。高負荷への対応として無条件に `1` へ変更せず、まず接続レートとポート使用を見直します。[Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html)
- `nf_conntrack_count` が `nf_conntrack_max` に迫る、またはジャーナルにテーブル満杯が出る場合、接続負荷を抑えた上でカーネルメモリーの余裕を見て上限を調整します（例 `net.netfilter.nf_conntrack_max = 262144`）。conntrack を使っていないホストではこの項目を設定しません。[Linux conntrack sysctl](https://docs.kernel.org/networking/nf_conntrack-sysctl.html)
- QUIC の UDP バッファあふれを観測したら `net.core.rmem_max = 7340032` と `net.core.wmem_max = 7340032` が目安です。既に大きい値を下げる必要はありません。quic-go が確保できるバッファの上限を上げます。[quic-go の UDP バッファ解説](https://quic-go.net/docs/quic/optimizations/#udp-buffer-sizes)

必要と判断した行だけ `sudoedit /etc/sysctl.d/90-kproxy.conf` で追加し、`sudo sysctl -p /etc/sysctl.d/90-kproxy.conf` で適用します。同じ負荷で待ち行列、ポート、メモリー、UDP ドロップを再測定してから上限を引き上げます。

## 8. 起動と外部からの確認

検証端末を許可した状態で起動します。`logs verify` は設定も読み込みますが、待受・TLS・禁止ドメインファイルなどは起動で確認します。ログ件数が0の検証成功は、まだ照合できる通信記録がない状態です。

```bash
sudo systemctl enable --now kproxy
systemctl status kproxy --no-pager
systemctl show kproxy -p ActiveState -p LimitNOFILE
sudo journalctl -u kproxy -b -n 100 --no-pager
sudo ss -lntup
```

サーバー外の試験端末で、設定したリスナーごとに実行します。`--noproxy ""` で環境の NO_PROXY による迂回を防ぎ、公開証明書の検証を有効にしたまま試します。`--proxy-http2` は HTTP/2 対応ビルド、`--proxy-http3` は 8.21.0 以降の HTTP/3 プロキシ機能を有効にしたビルドが必要です。`curl -V` と `curl --help all` で確認します。通常の `--http3` は宛先向けの指定です。HTTP/3 プロキシを提供する場合は対応ビルドを別の試験端末に用意します。[curl マニュアル](https://curl.se/docs/manpage.html#--proxy-http3)

```bash
proxy_host=proxy.example.com
curl --noproxy "" -4 -fsSv --max-time 20 \
  --proxy "https://$proxy_host:8443" https://example.com/
curl --noproxy "" -6 -fsSv --max-time 20 --proxy-http2 \
  --proxy "https://$proxy_host:8443" https://example.com/
curl --noproxy "" -fsSv --max-time 20 --proxy-http3 \
  --proxy "https://$proxy_host:8443" https://example.com/
# 平文 HTTP / SOCKS5 を有効にした場合だけ
curl --noproxy "" -fsSv --max-time 20 --proxy "http://$proxy_host:8080" http://example.com/
curl --noproxy "" -fsSv --max-time 20 --proxy "http://$proxy_host:8080" https://example.com/
curl --noproxy "" -fsSv --max-time 20 --proxy "socks5h://$proxy_host:1080" https://example.com/
```

公開するアドレスファミリーごとに各リスナーを試します。SOCKS5 over TLS を有効にした場合は、外部の Ubuntu / Debian 検証端末で次を Bash に入力し、その後別端末で curl を実行します。ローカルの stunnel が TLS 接続を確立し、証明書チェーンと名前を照合します。[stunnel の認証設定](https://www.stunnel.org/auth.html)

```bash
sudo apt install stunnel4
proxy_host=proxy.example.com
stunnel4 /dev/stdin <<EOF
foreground = yes
[kproxy-socks-tls]
client = yes
accept = 127.0.0.1:11081
connect = $proxy_host:1081
sni = $proxy_host
verifyChain = yes
CAfile = /etc/ssl/certs/ca-certificates.crt
checkHost = $proxy_host
EOF
```

```bash
curl --noproxy "" -fsSv --max-time 20 --proxy socks5h://127.0.0.1:11081 https://example.com/
```

公開前に、許可端末から拒否も試します。次の例は宛先 ACL により CONNECT が拒否されるべき通信です。curl が失敗し、アクセスログにポート拒否・宛先 IP 拒否がそれぞれ出ることを確認します。別途、未許可の端末では試験運用中の接続が拒否され、公開側から管理ポートに到達できないことも確認します。

```bash
curl --noproxy "" -v --max-time 10 --proxy "https://$proxy_host:8443" https://example.com:25/
curl --noproxy "" -v --max-time 10 --proxy "https://$proxy_host:8443" https://10.0.0.1/
```

サーバー上で、通信終了後に当日のファイルの `listener`、`proto`、`result`、外向き IP・ポートを確認します。接続試験では HTTP/2 や HTTP/3 の指定が期待どおりの受付プロトコルになったこともここで確認できます。

```bash
sudo journalctl -u kproxy -b -n 100 --no-pager
sudo tail -n 20 "/var/log/kproxy/access-$(TZ=Asia/Tokyo date +%Y%m%d).jsonl"
sudo -u kproxy kproxy logs verify -config /etc/kproxy/config.yaml
sudo nft list table inet kproxy_filter
```

UID による出力制限は、サーバー上で同じ管理用ポートに対してアカウントを変えて確認できます。一般の管理ユーザーでは認証前の `401` が返り、`kproxy` UID では接続が失敗して `fib daddr type local` のカウンターが増えます。

```bash
curl -q --noproxy '*' -sS --max-time 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/
sudo -u kproxy curl -q --noproxy '*' -sS --max-time 3 http://127.0.0.1:9090/
sudo nft list chain inet kproxy_filter kproxy_output
```

ダッシュボードは管理端末から SSH で接続し、ブラウザーで `http://127.0.0.1:19090/` を開きます。SSH のホスト鍵を確認し、設定したユーザー名と元のパスワードを使います。

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:19090:127.0.0.1:9090 operator@proxy.example.com
```

## 9. 公開前チェック

以下がすべて揃ってから、公開先と対応プロトコルを告知します。

- [ ] A・AAAA と PTR が一致し、公開する IPv4・IPv6 の到達性、実際の外向き IP、NAT がある場合の照合手順を確認した。
- [ ] 契約上の公開可否、上流 DDoS 対応、届出等の確認、利用規約・プライバシーポリシー・保存期間の公開、通報・照会窓口の受信を確認した。
- [ ] 配布物のチェックサムとビルド証明を確認し、`kproxy version` で配布版を確認した。
- [ ] SSH、選んだ TCP・UDP ポートと必要な基盤通信のみ許可し、9090 を外部に公開していない。出力の UID 制限、宛先 ACL、SMTP・内部アドレスの拒否を確認した。
- [ ] 外部から全公開リスナーの正常系と拒否系を試し、ログと管理画面で試験通信を照合した。接続上限と自動 BAN の値を確認した。
- [ ] 証明書の名前・期限・権限、更新タイマー、DNS-01 の試験、配備 hook を確認した。
- [ ] NTP が同期し、空き容量・同期・証明書期限・ログコピー失敗に通知が設定された。確定ファイルの別ホストへのコピーとそこからの検証・取り出しを試した。
- [ ] 上記を満たした後に `acl.allow_client_cidrs: []` に変更し、`sudo systemctl restart kproxy` を実行した。それまで未許可だった外部端末から成功し、宛先 ACL とファイアウォールの拒否が維持されていることを確認した。

## 10. 日常運用と照会

### 監視

管理画面で同時接続・セッションと BAN を、外部監視で IPv4・IPv6 と有効なリスナーへの実際の中継を確認します。ホスト上ではログ書込エラー、空き容量の警告、再起動、CPU、FD、回線、ディスク容量と inode、NTP、証明書の期限を監視します。ディスクは容量・増加率に応じて、例として80%で警告、90%で当番へ通知します。

同梱の systemd ユニットは `MemoryMax=80%` でサービスのメモリ使用量を物理メモリの80%に制限します。上限内に収まらずサービスが OOM で停止した場合は、`Restart=on-failure` で再起動を試みます。

```bash
sudo journalctl -u kproxy --since '1 hour ago' --no-pager
df -h /var/log/kproxy
df -i /var/log/kproxy
sudo du -sh /var/log/kproxy
pid=$(systemctl show -p MainPID --value kproxy)
if [[ $pid -gt 0 ]]; then sudo ls -1 "/proc/$pid/fd" | wc -l; fi
chronyc tracking
```

### 日次コピーと保管

確定日ごとに `.jsonl` と `.jsonl.gz` のどちらか一方と、対応する `.jsonl.sha256` を毎日、別ホストへ転送します。両形式がある日は kproxy と同じく未圧縮分を優先します。日付が変わってから最初の記録を処理する際のローテーション、または正常停止でマニフェストが作られます。同日再起動で追記されることがあるため、当日分と最新ファイルを除きます。日次の外形試験で新しい日の記録を作り、前日の通信があったのに保管先にペアが届かない場合は通知します。圧縮によるファイルの切替と転送が重なってコピーに失敗したら、切替後に再実行します。

下の例では、保存先の管理者が `log-receiver` の SSH アカウントと書き込み可能な受け入れ用ディレクトリ `/srv/kproxy-incoming/proxy-01/` を作ります。保存先では受け入れアカウントから確定済みの保管先への上書き・削除を禁止し、別アカウントにより検証済みのペアを追記専用または保持ロック付きの保管先へ格納します。

```bash
sudo apt install rsync cron
sudo install -d -m 0700 /root/.ssh
sudo test -e /root/.ssh/kproxy-log-copy || \
  sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/kproxy-log-copy
sudo cat /root/.ssh/kproxy-log-copy.pub
```

表示された公開鍵を保存先の `log-receiver` に登録し、接続できる送信元と受け入れ用の権限に絞ります。別経路で照合した保存先の SSH ホスト鍵をプロキシ側の `/root/.ssh/known_hosts` に登録してから、以下を設定します。保存先ホスト名とディレクトリは実際の値に差し替えます。

```bash
sudo tee /usr/local/sbin/kproxy-copy-closed-logs >/dev/null <<'EOF'
#!/bin/bash
set -euo pipefail
umask 077
export LC_ALL=C
shopt -s nullglob
cd /var/log/kproxy
declare -A days=()
latest=
for path in access-????????.jsonl access-????????.jsonl.gz; do
  file=${path%.gz}
  days["$file"]=1
  if [[ $file > $latest ]]; then latest=$file; fi
done
today="access-$(TZ=Asia/Tokyo date +%Y%m%d).jsonl"
files=()
for file in "${!days[@]}"; do
  [[ $file < $today && $file < $latest ]] || continue
  [[ -f $file.sha256 ]] || { echo "manifest missing: $file" >&2; exit 1; }
  path=$file
  [[ -f $path ]] || path=$file.gz
  files+=("$path" "$file.sha256")
done
(( ${#files[@]} > 0 )) || exit 0
rsync -rt -e 'ssh -i /root/.ssh/kproxy-log-copy -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes' -- "${files[@]}" \
  log-receiver@backup.example.com:/srv/kproxy-incoming/proxy-01/
EOF
sudo chmod 0750 /usr/local/sbin/kproxy-copy-closed-logs
sudo /usr/local/sbin/kproxy-copy-closed-logs
sudo tee /etc/cron.d/kproxy-log-copy >/dev/null <<'EOF'
15 3 * * * root /usr/local/sbin/kproxy-copy-closed-logs
EOF
sudo systemctl enable --now cron.service
```

ジョブは OS のローカル時刻の03:15に実行します。受け入れ側でペアが揃ったら、原本を対象に `kproxy logs verify` を実行し、検証時刻と通番の範囲を記録します。複数日分の連続性を確認するときは連続した確定日ファイルをまとめて検証します。コピー先への到着と検証結果を監視します。時系列のハッシュだけでは、同じ権限でファイルとマニフェスト一式が置き換わった場合の比較点が失われます。別権限・別ホストにその日の確定データとマニフェストを保持することで、元ホストの侵害や削除の後にも比較できます。[ログ運用ガイド](LOGGING.md#保全と完全性の確認)

アクセスログの期限切れは kproxy が処理します。別ホストのライフサイクルも公開した期間と保全指示に合わせます。`admin-audit.jsonl` は日次アクセスログの自動削除・ハッシュ検証の対象外なので、アクセスを制限し、別に保存期間とローテーションを設けます。確定原本とマニフェストは編集しません。

### 通報対応、BAN と照会

通報から時刻・タイムゾーン、プロキシ発信元 IP・ポート、通報先の宛先 IP・ポートを受け取ります。指定区間に重なる記録を検索し、ポートの再利用や時刻のずれも考慮して突合します。以下は架空の値です。稼働中のトンネルについては管理画面のセッションも確認します。

```bash
sudo -u kproxy kproxy logs search -config /etc/kproxy/config.yaml \
  --from "2026-12-22T09:14:29+09:00" --to "2026-12-22T09:14:32+09:00" \
  --out-ip 192.0.2.10 --out-port 50000 --dest-ip 203.0.113.20 --dest-port 443
```

一致した接続の利用元を確認し、必要な範囲と期限を決めて管理画面の「BAN」で追加します。稼働中のトンネルも止める場合は「セッション」で該当接続を切断します。解除は管理画面で行います。恒久的な拒否を設定で管理する場合は `acl.deny_client_cidrs` または宛先側の拒否リストを更新して再起動します。通報元への返答は受付、対処、再発連絡の方法に絞り、ログ開示は所定の手続で扱います。

捜査関係事項照会・令状を受けた場合は、受付日時、書類と照会条件、開示範囲の承認、保全した原本、取り扱い担当、提出方法を記録します。以下は、承認済みの担当者が確定ペアを閲覧できる読み取り専用の保管先からコピーし、通報の時刻・接続 ID に絞って出力する例です。照会範囲に合う日付とフィルターに置き換えます。追記中の日付も必要なら、正常停止後に確定させるか、整合性のあるスナップショットを保全します。

```bash
(
  set -euo pipefail
  umask 077
  archive=/mnt/kproxy-evidence/proxy-01
  day=20261222
  case_dir=$(mktemp -d /var/tmp/kproxy-case.XXXXXXXX)
  mkdir "$case_dir/records"
  file="$archive/access-$day.jsonl"
  path=$file
  [[ -f $path ]] || path=$file.gz
  cp -- "$path" "$file.sha256" "$case_dir/records/"
  # ログの場所と照会時刻の基準だけを指定した、保全用の設定
  cat >"$case_dir/config.yaml" <<EOF
server:
  timezone: Asia/Tokyo
log:
  dir: "$case_dir/records"
EOF
  cd "$case_dir"
  if kproxy logs verify -config config.yaml >verify.txt 2>&1; then
    printf 'exit_code=0\n' >>verify.txt
  else
    code=$?
    printf 'exit_code=%s\n' "$code" >>verify.txt
    cat verify.txt >&2
    exit "$code"
  fi
  from=2026-12-22T09:14:29+09:00
  to=2026-12-22T09:14:32+09:00
  conn_id=abc123-1
  for format in csv text jsonl; do
    kproxy logs export -config config.yaml --from "$from" --to "$to" \
      --conn-id "$conn_id" --format "$format" --out "extract.$format"
  done
  printf '保全資料: %s\n' "$case_dir"
)
```

検証件数と抽出結果を照会条件と照合し、必要な CSV またはテキスト、該当する元の JSONL 行、原本に対する検証結果を承認済みの方法で提出します。抽出 JSONL の飛び番は原本と照合します。CSV 出力や端末の表示を原本の代用にすると日次ファイルの検証ができなくなります。[ログ運用ガイド](LOGGING.md)

### バックアップと更新

`/etc/kproxy` と `/var/lib/kproxy` を更新前と定期的にバックアップします。設定のハッシュや TLS 秘密鍵、BAN 情報を含むため、下の例では root のみが読める場所に出力し、別ホストへ暗号化して移します。手動導入のユニット・drop-in、ファイアウォール、Certbot の設定・資格情報も、それぞれの復元に必要な範囲で保護します。アクセスログは日次コピーで別に保管します。

```bash
sudo install -d -m 0700 /root/kproxy-backups
sudo tar -C / -czf "/root/kproxy-backups/kproxy-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" \
  etc/kproxy var/lib/kproxy
```

GitHub の新しい .deb は「3. GitHub Release からインストール」と同じ手順で対象バージョンを検証し、`sudo apt install ./kproxy_*.deb` で更新します。dpkg の conffile である `/etc/kproxy/config.yaml` はローカル変更を保持できます。差分の選択を求められたら現行設定を保持し、新しい項目を確認して取り込みます。パッケージ更新では稼働中のサービスだけが再起動されます。停止中のサービスは停止したままです。更新後に版、稼働状態、外部からの通信、ログ記録を確認します。

tar.gz 版は検証したバイナリを `/usr/local/bin/kproxy` に更新し、ユニットにも変更を適用した場合は `sudo systemctl daemon-reload` を実行します。稼働中のプロセスだけ新バイナリに切り替えるには `sudo systemctl try-restart kproxy` を使います。.deb を削除する際、`apt remove` は設定・ログ・BAN を保持し、`apt purge` はそれらを削除します。保全と復元の確認を先に行います。

## 11. インシデント対応

| 事象 | 初動と復旧 |
| --- | --- |
| 攻撃に使われた・ブロックリストに載った | 時刻と宛先、発信元 IP・ポートを取得し、確定原本とマニフェストを保全します。利用元を期限付きで BAN、既存トンネルを切断し、必要な宛先 ACL を追加します。継続する場合は `sudo systemctl stop kproxy` または提供元のファイアウォールで公開を止めます。再発防止を確認後、提供元・リスト運営者へ対処内容を伝え、解除手順に従います。 |
| 急なトラフィック増加 | `sudo nft list table inet kproxy_filter`、`ss -s`、ダッシュボード、ジャーナル、回線グラフで飽和箇所を確認します。宛先・利用者ごとに偏る場合は制限と BAN を調整し、ホストの手前で回線が飽和していれば提供元へ DDoS 緩和を依頼します。必要に応じ公開を一時停止します。 |
| ディスク満杯 | `df -h` と `df -i`、`sudo journalctl -u kproxy` で確認します。アクセスログの致命的な I/O エラーで kproxy は受付を終了し、ユニットは失敗時に再起動を試みます。収容を止めて状況を保全し、容量を追加するか、別保管済みで期限切れのデータを保全指示に沿って整理します。現在のログは切り詰めず、復旧後は検証し、記録が欠けた可能性のある時間帯を残します。 |
| 証明書の期限切れ・更新失敗 | `sudo certbot certificates`、`sudo journalctl -u certbot.service -u kproxy --since today` で DNS トークン、タイマー、配備時のエラーを確認します。原因を直して `sudo certbot renew --cert-name proxy.example.com` を実行し、必要に応じて deploy hook を手動実行します。外部から `openssl s_client -connect proxy.example.com:8443 -servername proxy.example.com -verify_hostname proxy.example.com -verify_return_error </dev/null` と curl で新しい証明書・中継を確認します。 |
