# Secure Boot を有効にしたまま hwpassport を実行する (MOK 署名)

ステータス: **準備段階です。実機での検証は行っていません。** この文書は「オプション 2」、つまり
`hwpassport.efi` を自前の鍵で署名し、その鍵を各 PC に登録して、Secure Boot を ON にしたまま
ファームウェアに起動を許可させる方法を説明します。現状の hwpassport は Secure Boot を OFF にした
ときだけ動作します。

英語版: `docs/secure-boot-signing.md`。補助スクリプト: `tools/secureboot/`。

## 1. 基礎知識 (簡単な説明)

- **Secure Boot**: UEFI ファームウェアは、署名が信頼されたキー (`db` に登録されたキー) に
  連なる EFI バイナリだけを起動します。既定の `db` には Microsoft のキーが入っています。
- **shim**: Linux ディストリビューションが使う、Microsoft 署名済みの小さな第 1 段階ローダーです。
  shim には、ディストリビューション独自のキーが組み込まれているほか、**MOK** リストに登録された
  追加のキーも信頼します。
- **MOK (Machine Owner Key)**: PC の所有者が追加できる鍵で、NVRAM に保存された MOK リストに登録
  します。この鍵で署名されたバイナリは、Secure Boot が ON のままでも shim 経由で読み込まれます。
  出典: [shim README](https://github.com/rhboot/shim/blob/main/README.md)
- **MokManager** (`mmx64.efi`): shim に同梱される小さな UEFI プログラムです。MOK の変更が保留されて
  いるとき起動時に動き、変更を依頼したときに設定したワンタイムパスワードを求めたうえで、変更を反映
  します。動作の詳細は、このセッションでは shim のビルド文書で「インストール対象に含まれる」ことを
  確認した範囲にとどまり、未検証です。
- **mokutil**: MOK の変更を依頼 (`--import`, `--delete`) し、登録済みのキーを一覧表示する Linux
  のツールです ([mokutil man ページ](https://manpages.ubuntu.com/manpages/noble/man1/mokutil.1.html))。
  依頼した変更は、次回の再起動時に MokManager が実行されてから有効になります。

## 2. 鍵の作成 (一度だけ)

一度だけ実行します。出力したファイルはオフラインで厳重に保管してください。

```sh
tools/secureboot/make-mok-key.sh "PF Cert Local MOK 2026" <出力ディレクトリ>
```

```powershell
tools/secureboot/make-mok-key.ps1 -CN "PF Cert Local MOK 2026" -OutDir <出力ディレクトリ>
```

作成されるファイル:

| ファイル | 形式 | 用途 |
|---|---|---|
| `MOK.key` | PEM、RSA 2048、パスフレーズなし | **秘密鍵。** 署名専用です。USB メモリやリポジトリには絶対に入れないでください。 |
| `MOK.crt` | PEM 形式の X.509 | 署名ツールで使う証明書 |
| `MOK.cer` | DER 形式の X.509 | 登録用 (`mokutil --import`)。必要に応じて USB メモリにコピーします。 |

証明書の仕様: RSA 2048、SHA-256、有効期間 10 年、`CA:FALSE`、
`keyUsage=digitalSignature`、`extendedKeyUsage=codeSigning`。codeSigning の EKU は、shim の
`ENABLE_CODESIGN_EKU` オプションが要求するものです
([shim BUILDING](https://github.com/rhboot/shim/blob/main/BUILDING))。

秘密鍵は、ご自身が管理する 2 か所以上にオフラインでバックアップしてください。秘密鍵が漏えい
すると、登録済みの PC で任意のプログラムを起動できる署名を第三者が作れてしまいます。紛失した場合は、
同じ鍵で新しい署名を作れなくなり、各 PC で鍵を登録し直す必要があります。

## 3. hwpassport.efi への署名

通常どおりビルドします。

```
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

署名します (入力ファイルは変更されず、出力は新規ファイルである必要があります)。

```sh
tools/secureboot/sign-efi.sh hwpassport.efi MOK.key MOK.crt hwpassport.signed.efi   # Linux、sbsigntools
```

```powershell
tools/secureboot/sign-efi.ps1 -In hwpassport.efi -Key MOK.key -Cert MOK.crt -Out hwpassport.signed.efi   # Windows、osslsigncode
```

どちらのスクリプトも、署名済みファイルの SHA-256 を表示します。USB 媒体を作成した記録とともに
保存してください。ビルドするたびに再署名が必要です。

## 4. ブートチェーンの選択肢

Secure Boot は、チェーン内の各バイナリを検証します。ここでは次の選択肢を検討します。

### 選択肢 (a): Microsoft 署名済み shim を起動し、署名済みファイルを第 2 段階として読ませる (まず試す案)

USB の EFI システムパーティション (ESP) の構成例です (`EFI/BOOT/` はリムーバブルメディアの標準パス)。

```
EFI/BOOT/BOOTX64.EFI   <- ディストリビューション配布の Microsoft 署名済み shimx64.efi
EFI/BOOT/mmx64.efi     <- 同じパッケージに含まれる MokManager
EFI/BOOT/grubx64.efi   <- 署名済みの hwpassport.signed.efi を名前変更したもの
```

shim は、自分と同じディレクトリにある `grubx64.efi` を第 2 段階として読み込みます (shim の既定の
名前です。使用する shim のバージョンで必ず確認してください)。shim は、このファイルを組み込みの
ベンダー鍵と MOK リストで検証します。登録後は、MOK で署名したファイルが検証を通ります。
出典: [shim README](https://github.com/rhboot/shim/blob/main/README.md)

注意点:
- このファイルは GRUB ではありません。hwpassport は、ローダーから特定の方法で
  loaded-image のハンドルを受け取ることを前提としていません。この構成で、USB 上の自身のデバイスを
  見つけて `\hwpassport\` に書き込めるかは **未検証**です。
- ディストリビューションの shim は後のリリースで差し替わります。使用した shim のバージョンと
  SHA-256 を USB 作成時に固定して記録してください。
- shim は Microsoft の署名を受けたものを使います。shim 自体に署名する必要はありません。

### 選択肢 (b): ディストリビューションの shim と署名済み GRUB を使い、GRUB から hwpassport を chainload する

Secure Boot 有効時、GRUB の `chainloader` コマンドは shim lock プロトコル (`shim_lock` verifier)
を通じて対象イメージを検証します。したがって、GRUB 自体が shim から起動され、Secure Boot が有効
であれば、MOK で署名した `hwpassport.signed.efi` を chainload できます
([GNU GRUB マニュアル、UEFI secure boot and shim](https://www.gnu.org/software/grub/manual/grub/html_node/UEFI-secure-boot-and-shim.html))。
また、Secure Boot 有効時の GRUB はロックダウンモードになり、一部のコマンドが制限されます。

条件:
- GRUB は、ディストリビューションの署名済み `grubx64.efi` である必要があります (または shim が
  信頼する鍵で署名した自前ビルド)。署名のない GRUB では shim lock プロトコルが使われません。
- `boot/grub/custom.cfg` の起動項目 (`chainloader /EFI/hwpassport/hwpassport.efi`) は、
  **署名済み**のファイルを指す必要があります。

### SystemRescue のブートメディアは Secure Boot に対応していますか

**確認できていません。ご自身で検証されるまでは、非対応として扱ってください。**

- SystemRescue の公式サイトは、ISO を CD/DVD または USB から起動できると説明しています。
  今回確認したページには Secure Boot、shim、署名済みブートローダーへの言及はありませんでした
  ([system-rescue.org](https://system-rescue.org/))。
- SystemRescue のソースリポジトリの issue では、Secure Boot と shim の併用時に GRUB のメニューが
  表示されずコマンドラインに落ちること、設定ファイルを手動で読み込むと「prohibited by secure
  boot policy」で失敗することが報告されています。その issue の状態は確認できず、ページ上に
  メンテナーの返信もありませんでした
  ([gitlab issue 420](https://gitlab.com/systemrescue/systemrescue-sources/-/issues/420))。

したがって、標準の SystemRescue USB では、Secure Boot を有効にしたまま選択肢 (b) は動作しない
と想定されます。選択肢 (a) は GRUB を使わず、SystemRescue に依存しません。ディストリビューション
の署名済み shim と GRUB を使って USB を組み、そこに `custom.cfg` を置くという変形案もありますが、
**これは未検証**です。

## 5. 各 PC への鍵の登録

登録は **PC ごとに一度**、物理的にその PC の前で行う必要があります (コンソールでのキー入力が
必要です)。登録は依頼として保存され、次回の起動時に MokManager が適用します。

### 方法 A: その PC 上の Linux から mokutil で依頼する

1. 対象 PC で任意の Linux を起動します (Secure Boot が有効のままでも構いません)。
2. `MOK.cer` を PC にコピーします。
3. 登録を依頼します:
   ```sh
   sudo mokutil --import MOK.cer
   ```
   mokutil はワンタイムパスワードの入力を求めます (一般的な運用です。**今回読んだ man ページでは
   パスワードの要否は確認できませんでした**。お使いの mokutil のバージョンで確認してください)。
   このパスワードは控えておいてください。
4. 再起動します。青い MokManager の画面が表示されたら、**Enroll MOK**、**Continue**、**Yes** の順に
   選び、パスワードを入力してから **Reboot** します。

### 方法 B: MokManager の「Enroll key from disk」を使う

MokManager のメニューには **Enroll key from disk** があり、USB メモリ上の `MOK.cer` を読み込めます。
ただし、MokManager は通常、MOK の変更が保留されているときにだけ起動し、その保留情報は PC の NVRAM
に保存されます。PC 上に Linux がなければ保留を依頼する標準的な手段がないため、ここで説明する手順では
**単独の方法にはなりません**。ファームウェアのブートメニューから `mmx64.efi` を直接起動する方法は
**未検証**です。

使う場合: `MOK.cer` を FAT 形式の USB メモリに置き、MokManager を起動させ、**Enroll key from disk**
を選んで `MOK.cer` を指定し、確定してから再起動します。

方法 A が文書化された手順です。どちらの方法も、実機での検証は行っていません。

## 6. 動作確認

登録後、対象 PC で Linux のシェルから次を確認します。

```sh
mokutil --sb-state        # 期待値: SecureBoot enabled
mokutil --list-enrolled   # 期待値: PF Cert の CN を含む証明書が表示される
```

次に、Secure Boot を ON のまま USB から起動し、hwpassport が起動して出力を USB の `\hwpassport\`
に書き込むことを確認します。署名時に表示された SHA-256 と、USB 上のファイルの SHA-256 を比べて
ください。

## 7. 鍵の削除

PC 上の Linux から次を実行します。

```sh
sudo mokutil --delete MOK.cer
```

再起動し、MokManager で削除を確定します (**Delete MOK**)。登録も削除も、次回の起動時に
MokManager の操作が必要です。

別の方法として、ファームウェアの Secure Boot メニューから、すべての MOK 鍵を消去することもできます
(「setup mode にリセット」や「既定のキーを復元」などの名称です)。ほかの鍵も消える場合があるため、
注意してください。

## 8. リスクと注意点

- **Secured-core PC や「Microsoft 3rd party UEFI CA を許可」が無効な環境**: Microsoft 署名の shim を
  読み込むには、Microsoft の 3rd-party CA が `db` に必要です。企業管理ポリシーや Secured-core の設定で
  削除されている場合があります。**お使いの機種では未検証です。**
- **SBAT による失効**: shim の SBAT の仕組みにより、既知の脆弱性がある古い shim が拒否されることが
  あります。昨日まで動いていた shim が、更新後に拒否される可能性があります。常に最新の shim を使って
  ください。
- **Microsoft UEFI CA 2011 から 2023 への移行**: Microsoft は、KEK CA 2011 が 2026 年 6 月に期限切れ
  になると説明しています。期限切れでも、2011 で署名済みのバイナリは無効になりません。ただし、2023 の
  証明書を持たない機器では、新しく署名された shim が起動できない可能性があります。2025 年以降、
  Microsoft は shim の提出に対して 2011 と 2023 の両方で署名したものを返すようになったと、LWN が
  報じています ([Microsoft サポート](https://support.microsoft.com/help/5062710)、
  [Microsoft Tech Community](https://techcommunity.microsoft.com/t5/hardware-dev-center/signing-with-the-new-2023-microsoft-uefi-certificates-what/ba-p/4455787)、
  [LWN](https://lwn.net/Articles/1079808/))。お使いの PC の現状は、`mokutil --list-enrolled` や
  ファームウェアの DB で確認してください。**実機では確認していません。** Microsoft の警告によれば、
  2023 の証明書を含まない既定値へファームウェアをリセットすると、Windows のブートコンポーネントも
  ブロックされる場合があります。
- **物理的な立ち会い**: 登録には、一度は PC の前に人が必要です。遠隔で完結させる手段はありません。
- **Secure Boot を OFF にした場合**: 現状どおり、OFF のままでも hwpassport は動作します。この文書の
  内容で、その動作は変わりません。
- **計測ブート (PCR7)**: MOK で署名したバイナリや shim を読み込むと、TPM の PCR の値が変わります
  (shim は、読み込んだイメージのダイジェストで PCR を拡張します。README の記述による)。
  **hwpassport は PCR を読み取らないため、出力への影響はありません。** 将来、構成証明に使う場合は、
  別途検討が必要です。
- **鍵の漏えい**: `MOK.key` が漏えいすると、登録済みの PC で誰でも署名したプログラムを起動できます。
  漏えいのおそれがあるときは、該当する PC で登録を削除してください (第 7 項)。
- **USB 媒体の信頼性**: 検証されるのは署名だけです。USB 上のファイルは、書き込み権限を持つ人なら
  差し替えられます。SHA-256 の値を照合してください。

## 9. 実機で検証していない項目

- 実機で Secure Boot を ON にして起動させていません。鍵の登録も実施していません。
- sbsign/sbverify と osslsigncode はインストールされていないため、署名の実行は行っていません。
  生成した鍵は openssl でのみ確認しています。
- hwpassport を shim の下で `grubx64.efi` として読み込んだときに動作するか (選択肢 a) は不明です。
- SystemRescue のブート経路が Secure Boot に対応しているかは不明です (第 4 項を参照)。
- 上記の shim や MokManager の動作は、shim の文書と一般的なディストリビューションの運用に基づく
  説明です。BUILDING と testplan の文書は全文を読んでいません。

## 10. 出典

- shim README: https://github.com/rhboot/shim/blob/main/README.md
- shim BUILDING (VENDOR_CERT_FILE、ENABLE_SHIM_CERT、ENABLE_CODESIGN_EKU、MokManager):
  https://github.com/rhboot/shim/blob/main/BUILDING
- mokutil man ページ: https://manpages.ubuntu.com/manpages/noble/man1/mokutil.1.html
- GNU GRUB マニュアル、UEFI secure boot and shim:
  https://www.gnu.org/software/grub/manual/grub/html_node/UEFI-secure-boot-and-shim.html
- SystemRescue: https://system-rescue.org/
- SystemRescue sources issue 420 (Secure Boot 下の GRUB):
  https://gitlab.com/systemrescue/systemrescue-sources/-/issues/420
- Microsoft、Secure Boot 証明書の期限切れと CA の更新: https://support.microsoft.com/help/5062710
- Microsoft Tech Community、2023 年の証明書での署名:
  https://techcommunity.microsoft.com/t5/hardware-dev-center/signing-with-the-new-2023-microsoft-uefi-certificates-what/ba-p/4455787
- LWN、shim と 2023 年の証明書: https://lwn.net/Articles/1079808/
- Fedora の自己署名に関する文書 (pesign/efitools による方法、比較用):
  https://fedoraproject.org/wiki/User:Pjones/SecureBootSelfSigning
