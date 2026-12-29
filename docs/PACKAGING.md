# kproxy の GitHub Releases と Ubuntu PPA 配布

## GitHub Releases

[GitHub Release](../.github/workflows/release.yml) は master の push・PR で公開前のビルドを行い、`v*` タグの push で再検証・ビルド・証明・公開を行います。タグは `v0.6.0` 形式の数字3組だけを受け付けます。通常の CI と別に起動するため、タグの対象は以下の検査が完了したコミットに限定してください。

1. **CI** で checks、race、integration、load、linux の両アーキテクチャ、govulncheck が成功していることを確認します。integration は curl の対応機能をログに出し、HTTP/3 CONNECT は常に Go クライアントでも検査します。両試験のネットワークは Linux の名前空間内の lo のみです。上流の `11.0.0.1/32` はローカル経路で、ホストのインターフェースには割り当てません。上流に許可するのは試験中に確保したポートのみです。実バイナリの `deny_private_destinations` は有効です。
2. **load** のジョブサマリーで 48 並列・計 5,760 件のプロトコル別 p99 と失敗数を確認します。失敗率の上限は各 0.1%、ピーク RSS は 256 MiB です。アイドル接続の期限後に接続・セッションは 0、goroutine 増加は 3 以内、FD 増加はログファイル 1 本分までとします。ヘッダー未完了の 64 接続を保持し、超過 16 件が拒否される間も別 IP の HTTP 要求が 1 秒以内に成功することを検査します。この値は同一ランナー内の回帰試験用です。実運用の収容数は別途計測してください。
3. **Ubuntu package** で既存の PPA ソースからの再ビルド・lintian・インストール・更新・削除、**RPM package** で両アーキテクチャのビルド・rpmlint と各環境のサービス試験が成功していることを確認します。
4. **GitHub Release** では verify、build (amd64 / arm64)、checksums が成功し、`kproxy-release` に tar.gz、.deb、RPM が各 2 個と `SHA256SUMS` があることを確認します。タグ前は attest と publish がスキップされます。リリース時は `git grep -n -F 0.6.0` で旧版の記載を探し、各ワークフローのプレビュー版番号、導入例、Debian と RPM の変更履歴を更新します。

[配布用ビルド](../packaging/build-release.sh) は Ubuntu 24.04 の x64 と Arm64 ランナーで各ネイティブ版を作ります。`ubuntu-24.04-arm` が利用できない場合は、組織のランナー設定または同等の Arm64 ランナーを用意してから公開してください。3 形式とも展開後の `kproxy version` を検査します。GitHub 用 .deb は `pkg.kproxy.github` ビルドプロファイルで setup-go の最新安定版を使い、dpkg 管理外の Go に Debian のソースパッケージ名を付けません。通常の PPA では従来どおり Ubuntu パッケージの Go を使い、`Static-Built-Using` にそのソースと版を記録します。

GitHub の .deb は系列を分けず、最初の Debian リビジョンを `0.6.0-1` とします。PPA は系列ごとに別のソースを登録するため `0.6.0-0ppa1~noble1` のように系列名を含めます。同じ upstream 版では `-1` の方が新しい扱いになるため、GitHub 版から同じ版の PPA に自動で切り替わることはありません。

タグ後は自動発行の `GITHUB_TOKEN` と OIDC で 7 ファイルにビルド証明を付け、同一の Actions 成果物から正式公開します。追加の secret は不要です。公開後に [README の検証・導入手順](../README.md) で、`gh attestation verify` のリポジトリ、ワークフロー、タグと SHA-256 を照合してください。PPA は別ワークフローです。未設定時は configuration の notice と upload のスキップを確認します。

## RPM

AlmaLinux・Rocky Linux・RHEL 9 / 10 向けに `kproxy-0.6.0-1.x86_64.rpm` と `kproxy-0.6.0-1.aarch64.rpm` を作ります。系列ごとの接尾辞は付けません。RHEL 系のバージョン 8 はサポート対象外です。

Ubuntu 24.04 に Docker、binutils、Go の最新安定版を用意し、対象コミットで `bash packaging/build-release.sh 0.6.0 "$(dpkg --print-architecture)" --rpm-only` を実行します。`HEAD` から tar.gz と同じ静的バイナリ（`CGO_ENABLED=0`）を作り、AlmaLinux 9 コンテナ内で [spec](../packaging/rpm/kproxy.spec) を使って `rpmbuild -bb` を実行します。展開したバイナリの版と内容を照合し、RPM を `dist/release/` に出力します。.deb と設定の[パス置換](../packaging/config.sed)、ユニット、マニュアルを共有します。

[RPM package](../.github/workflows/rpm.yml) は push・PR ごとに rpmlint を実行します。[除外する指摘](../packaging/rpm/rpmlint.toml) は静的リンク、設定と保存先の読み取り制限、RPM 署名の欠如です。配布元は GitHub のビルド証明で確認します。各アーキテクチャの同じ RPM を AlmaLinux・Rocky Linux・Red Hat UBI の 9 / 10 の init イメージで試験します。systemd を PID 1 として、初回の無効・停止、停止中と稼働中の再インストール、既定設定での `/robots.txt` の応答、PID の変更、設定と証跡の保持、削除後のログ検証を確認します。RHEL 実機や SELinux Enforcing での試験は含みません。

更新時は [README](../README.md#ダウンロードと検証) と同じ手順で新しい RPM を検証し、`sudo dnf upgrade "./$asset"` を実行します。稼働中の場合だけ再起動します。`/etc/kproxy/config.yaml` は `%config(noreplace)` です。編集済みの設定を維持し、配布側にも変更がある場合は `.rpmnew` と比較して必要な項目を取り込みます。

`sudo dnf remove kproxy` はサービスを停止し、変更した設定を `/etc/kproxy/config.yaml.rpmsave` に退避します。ログ、状態、専用アカウントは残ります。RPM に purge はありません。**以下は証跡、BAN、同意記録、証明書や秘密鍵を含む設定を削除します。** パッケージの削除後、保全と復元を確認し、不要になった場合だけ実行してください。

```bash
sudo rm -rf -- /var/log/kproxy /var/lib/kproxy /etc/kproxy
```

## DNF リポジトリ

[Publish DNF repository](../.github/workflows/rpm-repository.yml) はタグからの GitHub Release 成功後に、最新版の RPM を GitHub Pages に公開します。対象は RHEL 系のバージョン 9 / 10（x86_64・aarch64）です。導入は [README](../README.md#dnf-でインストールrhel-系) を参照してください。

1. GitHub の最新安定版から両アーキテクチャの RPM と `SHA256SUMS` を取得し、タグ・コミット・リリースワークフローのビルド証明とチェックサムを検証します。
2. [署名処理](../packaging/rpm/sign-repository.sh) は既存の `PPA_GPG_PRIVATE_KEY` と `PPA_GPG_PASSPHRASE` を使います。Launchpad にソースを送るときの署名鍵です。Ubuntu の APT 用リポジトリ鍵は Launchpad が管理します。RPM と `repodata/repomd.xml` の両方に署名します。署名によって RPM の SHA-256 は GitHub Release の原本と変わります。
3. AlmaLinux 9 / 10 で DNF による署名検証とインストールを行い、成功したら Pages に公開します。公開後は AlmaLinux 9 / 10 の両アーキテクチャで公開 URL から再検証します。
4. 同じ最新版を再公開する場合は GitHub Actions の **Publish DNF repository → Run workflow** で `master` を選びます。配布先は [kproxy.repo](https://kuronekoserver.github.io/kproxy/kproxy.repo) です。旧版は GitHub Releases から取得できます。

### 署名鍵の管理

公開鍵の指紋は `761C 8866 4AD2 E617 0C2D 8F17 5920 2A1F ABDC 3D51` です。署名と公開は GitHub Actions 内で完結し、作業 PC に秘密鍵を置く必要はありません。Actions Secrets は秘密鍵を復元するためのバックアップには使えません。失効・更新に備えて原本とパスフレーズを安全な別の保管先で管理してください。鍵の期限を延長した場合は Secrets と配布する公開鍵を更新し、既存の利用者にも更新方法を案内します。

署名エラー時は `gpgcheck` と `repo_gpgcheck` を有効にしたまま、鍵の指紋・期限、公開状況、メタデータの更新を確認します。

## Ubuntu PPA

配布先は [`ppa:kuronekoserver/kproxy`](https://launchpad.net/~kuronekoserver/+archive/ubuntu/kproxy) です。アップロード先は GitHub の `LAUNCHPAD_PPA` で設定します。

## 配布の流れ

1. PR と push のたびに [Ubuntu package](../.github/workflows/deb.yml) が Ubuntu ランナーの系列向けに署名なしのソースパッケージを作ります。`.dsc` を展開してバイナリをビルドし、lintian、インストール、サービスの状態、削除時のログ保全を検査します。
2. リリース担当者が検証済みのコミットに `v0.6.0` 形式のタグを付けて push すると、[Release Ubuntu PPA](../.github/workflows/release-ppa.yml) が全系列のソースを作成します。タグのワークフローと通常の CI は独立して動くため、タグを付ける前に対象コミットの CI 結果を確認してください。
3. GitHub Actions は一時的な `GNUPGHOME` で各系列の `.dsc`、`.buildinfo`、`_source.changes` を `debsign` で署名し、すべての署名が済んでから `dput` で送信します。終了時にエージェントを停止して鍵ディレクトリを削除します。
4. Launchpad が署名と権限を検査し、系列・アーキテクチャごとにソースから `.deb` をビルドして公開します。送信成功後も、受理メール、PPA の **View package details**、ビルドログと **Published** 表示を確認します。

## 対象系列と Go

2026 年 12 月 22 日時点の[標準サポート](https://ubuntu.com/about/release-cycle)を対象とします。[26.10 のリリース](https://lists.ubuntu.com/archives/ubuntu-announce/2026-October/000330.html)を含み、ESM 専用、サポート終了、開発中の系列は除きます。既定の一覧は [build-source.sh](../packaging/ppa/build-source.sh) 冒頭の `default_series` だけで管理します。

| Ubuntu | 系列 | 標準の golang-go | ビルド用 golang-1.27-go の取得先 |
| --- | --- | --- | --- |
| 22.04 LTS | jammy | 1.18 | golang-backports |
| 24.04 LTS | noble | 1.22 | golang-backports |
| 26.04 LTS | resolute | 1.26 | golang-backports |
| 26.10 | stonking | 1.27 | Ubuntu アーカイブ |

[Ubuntu の Go 一覧](https://ubuntu.com/developers/docs/reference/availability/go/)と[パッケージ検索](https://packages.ubuntu.com/search?keywords=golang)を参照してください。標準のメタパッケージとは別に、[Jammy](https://packages.ubuntu.com/jammy/golang-1.26-go)、[Noble](https://packages.ubuntu.com/noble-updates/golang-1.26-go)、[Resolute](https://packages.ubuntu.com/resolute-updates/golang-1.26-go) にも 1.26 系があります。ただし確認できた 1.26.8 は `go.mod` の下限 1.26.12 を満たしません。

`go.mod` は **1.26.12 を維持**します。ビルドには現行安定系列の **`golang-1.27-go (>= 1.27.0)`** を単独で指定し、APT が選んだ最新候補を `/usr/lib/go-1.27/bin/go` から実行します。Launchpad の依存解決で代替候補に頼らず、古い `/usr/bin/go` も使いません。通常の CI と govulncheck は `setup-go` の `stable`、`check-latest: true` を使います。新しい安定系列への更新時は `debian/control`、`debian/rules`、`deb.yml`、この手順を一緒に更新します。

**ビルド依存の確認**　2026 年 12 月 29 日時点で [Backports PPA](https://launchpad.net/~longsleep/+archive/ubuntu/golang-backports) の Jammy・Noble・Resolute に `golang-1.27-go` 1.27.5（amd64・arm64）があることを確認しました。系列を追加するときは PPA の **View package details** と下記の `apt-cache policy` で候補を確認してください。候補がない場合はその系列のビルド依存を解決できません。標準アーカイブで足りる Stonking ではテスト機に Backports を追加する必要はありません。

## Launchpad の初回設定

1. [Launchpad](https://launchpad.net/) に Ubuntu One でログインし、個人アカウントを有効にします。アップロード担当者のメールアドレスに `mirrors@krnk.org` を登録し、確認メールのリンクで認証します。チーム所有なら担当者にそのチームのアップロード権限を付与します。
2. 別途用意するアップロード専用 OpenPGP 鍵の UID は `KuronekoServer <mirrors@krnk.org>` とします。署名と確認メールの復号ができる鍵を使います。公開鍵だけを `gpg --keyserver hkps://keyserver.ubuntu.com --send-keys "$FINGERPRINT"` で登録します。
3. [OpenPGP keys](https://launchpad.net/~/+editpgpkeys) で完全なフィンガープリントを入力して **Import Key** を実行します。Launchpad から届く暗号化メールを手元で復号し、本文の確認リンクを開いて承認します。鍵が登録済みと表示されることを確認し、アカウントで求められる場合は [Ubuntu Code of Conduct](https://ubuntu.com/project/docs/contributors/setup/sign-ubuntu-code-of-conduct/) に署名します。[鍵登録の公式手順](https://ubuntu.com/docs/launchpad/user/how-to/import-openpgp-key/)
4. 所有者のプロフィールで **Create a new PPA** を開き、公開 PPA を作成します。所有者名と PPA 名を控えます。対象アーキテクチャを確認し、arm64 などが必要な場合は PPA の設定で有効にします。APT 用アーカイブ署名鍵は Launchpad が管理します。
5. PPA の **Edit PPA dependencies** で所有者 `longsleep`、PPA `golang-backports` を選択し、依存先に追加して保存します。対象 LTS のビルダーが利用します。kproxy の利用者にはこの追加は不要です。[PPA の依存関係とバージョン](https://ubuntu.com/docs/launchpad/user/reference/packaging/ppas/building-a-source-package/)

## GitHub の設定とリリース

リポジトリの **Settings → Secrets and variables → Actions** で次の3項目を登録します。タグの作成権限は信頼できるリリース担当者に限定します。

| 種別 | 名前 | 値 |
| --- | --- | --- |
| Repository secret | `PPA_GPG_PRIVATE_KEY` | 登録したアップロード鍵1本のパスフレーズ保護された ASCII armor 形式の秘密鍵。改行とヘッダーを含む |
| Repository secret | `PPA_GPG_PASSPHRASE` | その鍵のパスフレーズ |
| Repository variable | `LAUNCHPAD_PPA` | `ppa:kuronekoserver/kproxy` |

秘密鍵はファイルやログに出さず、GitHub CLI を使う場合は `gpg --armor --export-secret-keys "$FINGERPRINT" | gh secret set PPA_GPG_PRIVATE_KEY` で渡せます。パスフレーズは `gh secret set PPA_GPG_PASSPHRASE` の非表示入力で登録します。いずれかが空の場合は Actions に notice が出て、アップロードジョブはスキップされます。

公開時は README の宛先を確定し、`debian/changelog` の先頭を今回の変更内容と日付に更新します。バージョンは数字3組に限定します。例として検証済みのコミットで次を実行します。

```sh
git tag -s v0.6.0 -m 'kproxy 0.6.0'
git push origin refs/tags/v0.6.0
```

タグの署名には通常の Git 署名設定を使います。Noble 向けの最初のソース版は `0.6.0-0ppa1~noble1`、インストール後の表示は `kproxy 0.6.0` です。公開後は新しい Ubuntu 環境で [README の apt 手順](../README.md) を試し、`apt-cache policy kproxy` と `kproxy version` を照合してください。

### PPA への送信が途中で止まった場合

Launchpad で対象版のソースを確認し、受理待ち（Pending）と公開済み（Published）の系列を除きます。送信済みか不明な場合は受理結果を待ってください。受理済み系列の `.dsc` にある `Checksums-Sha256` から `.orig.tar.gz` の SHA-256 を取得します。

GitHub Actions の **Release Ubuntu PPA → Run workflow** で `master` を選び、署名済みタグ、未送信の系列名（複数なら空白区切り）、上記 SHA-256 を指定します。タグの署名を GitHub が検証済みで、再生成したソースのハッシュが一致した場合だけ署名・送信します。タグの付け直しは不要です。送信後は各系列の受理とバイナリの公開を確認します。

## Ubuntu でのローカル検証

systemd が動く使い捨ての Ubuntu で、対象コミットを新規チェックアウトして実行します。スクリプトが読むのは Git の `HEAD`（または `--ref` で指定したタグ・コミット）です。未コミットの変更は含みません。

```bash
set -euo pipefail
source /etc/os-release
sudo apt-get update
sudo apt-get install -y software-properties-common
if [[ $VERSION_CODENAME != stonking ]]; then
  sudo add-apt-repository -y ppa:longsleep/golang-backports
fi
sudo apt-get update
apt-cache policy golang-1.27-go
sudo apt-get install -y build-essential debhelper golang-1.27-go lintian man-db tzdata
export PATH="/usr/lib/go-1.27/bin:$PATH"
go version
bash packaging/ppa/build-source.sh 0.6.0 "$VERSION_CODENAME"
cd dist/ppa
base="kproxy_0.6.0-0ppa1~${VERSION_CODENAME}1"
arch=$(dpkg --print-architecture)
dpkg-source -x "$base.dsc" source
(cd source && dpkg-buildpackage -b -us -uc)
lintian --fail-on error "${base}_source.changes" "${base}_${arch}.changes"
sudo apt-get install -y "./${base}_${arch}.deb"
kproxy version
systemd-analyze verify kproxy.service
test "$(systemctl is-enabled kproxy)" = disabled
test "$(systemctl is-active kproxy)" = inactive
sudo -u kproxy kproxy logs verify -config /etc/kproxy/config.yaml
```

ソース準備時に `git archive` から一時展開し、`go mod vendor` で依存を取得します。全系列で同一の `kproxy_0.6.0.orig.tar.gz` に `vendor/` を含め、`debian/` は系列別に分けます。依存の更新時には `vendor/modules.txt` と各 LICENSE・NOTICE を照合し、`debian/copyright` を更新してください。バイナリビルドとテストは `GOPROXY=off`、`GOTOOLCHAIN=local`、`-mod=vendor` で実行します。lintian の override はありません。

系列を省略すると全系列、`--ref v0.6.0` で特定のタグ、`--revision 2` で `0ppa2` を指定できます。手動で署名する場合だけ `devscripts` と `gnupg` を導入して `--keyid "$FINGERPRINT"` を追加します。さらに `dput` を導入して `--upload "$LAUNCHPAD_PPA"` を明示した場合に送信します。受理済みの版は再利用できません。同一 upstream 版での再送では元の orig と SHA-256 が一致することを確認し、異なる場合は upstream 版を上げてください。

## サービスと証跡

`/etc/kproxy/config.yaml` は dpkg の conffile です。サービスは初回インストールでは起動も有効化もしません。更新時には稼働中の場合だけ再起動します。Jammy を含めて共通に使える `adduser --system --group` で専用アカウントを作ります。TLS を有効にするときは `/etc/kproxy/cert.pem` と `/etc/kproxy/key.pem` を用意し、秘密鍵の読み取りを root と kproxy グループに限定してください。

`/var/log/kproxy` と `/var/lib/kproxy` は `kproxy:kproxy`、モード `0750` です。`apt remove kproxy` では設定、アクセスログ、監査ログ、BAN を保持します。**`apt purge kproxy` は両ディレクトリの内容と dpkg が管理する設定を削除します。** 証跡を退避してから実行してください。`log.retention_days` による自動削除は日次アクセスログと対応するマニフェストに適用されます。管理監査ログの保管は別途設定します。詳細は [ログ運用ガイド](LOGGING.md) と [公開運用手順](DEPLOY.md) を参照してください。
