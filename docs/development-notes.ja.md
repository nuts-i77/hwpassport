# Hardware Passport 開発ノート（日本語）

> 開発・実機検証の記録です。利用方法は [README.md](../README.md)（英語）/ [README.ja.md](../README.ja.md)（日本語）を参照してください。文中の `samples/` は公開リポジトリには含まれません（実機のシリアル番号等を含むため）。

**OSを変えても「同じ物理ハードウェアである」ことを検証するための、OS非依存のハードウェア情報収集・正規化・検証ツール。**
TCG Platform Certificate（PF証明書）の作成・照合に使える情報を、製造時（UEFI/Windows/Linux）と運用時のどのOSからでも同じ基準で取得・比較することを目的とします。

## 設計原則

1. **OS固有コードは「生データの取得」だけ** — Raw SMBIOS テーブル、CPUID レジスタ等のバイト列のみを取得し、解析・正規化・比較は共通コア（`no_std`）で一度だけ行う。WMI や dmidecode の加工済み文字列は使わない。
2. **取得できなかった値を空文字やゼロで代替しない** — すべての属性に `state`（`present` / `placeholder` / `absent` / `unavailable`）を持たせる。
3. **取得元を必ず記録** — 属性ごとに `source`（例 `smbios:t1@0x07` = Type 1 のオフセット 0x07）、ソースごとに取得方式・SMBIOSバージョン・生テーブルの SHA-256 を記録。
4. **照合結果は二択にしない** — `match` / `mismatch` / `unverifiable` / `placeholder_match` / `no_value` / `only_left|right` を区別し、**取得不可は決して一致扱いしない**。
5. **情報の性質で分類** — `identity`（個体識別）/ `product`（製品識別）/ `configuration`（構成）/ `mutable`（正当に変更されうる）/ `os_dependent` / `dynamic`。

## 構成

```
crates/
  core/     hwpassport-core    no_std + alloc。SMBIOSパーサー、CPUID解釈、正規化、比較、ポータブル判定
  collect/  hwpassport-collect OS固有の取得（Windows: GetSystemFirmwareTable('RSMB') / Linux: /sys/firmware/dmi/tables）
  cli/      hwpassport         CLI
  uefi/     hwpassport-uefi    UEFI アプリ（hwpassport.efi）。core をそのまま使い、UEFI のプロトコルで生データだけを取得
```

### UEFI 版（v0.9〜、SMBIOS・CPUID・TPM・PCI・NVMe・ATA・NIC）

OS を起動する前に、UEFI のアプリとして収集します。解析・正規化は Windows / Linux 版と同じ `core` なので、出力 JSON はそのまま `diff` / `export-paccor` / `pf-check` にかけられます。

| 取得対象 | UEFI での取得方法 | 状態 |
|---|---|---|
| SMBIOS | 構成テーブル（SMBIOS3_TABLE_GUID を優先、無ければ SMBIOS_TABLE_GUID）の生テーブル | 第1段階で対応 |
| CPUID | CPU 命令 | 第1段階で対応 |
| TPM 2.0 | `EFI_TCG2_PROTOCOL.SubmitCommand` で OS 版と同じ生 TPM2 コマンド | 第1段階で対応 |
| PCI | `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL` でバスを走査し、構成空間（拡張領域を含む 4KB）を直接読む。ID は親ブリッジを辿った接続経路。ブリッジのサブシステム ID は Linux と同じく SSVID 機能（0x0D）から | 第2段階で対応 |
| NVMe | `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL` で Admin Identify（CNS=1）。物理コントローラのみ | 第2段階で対応（NVMe 搭載機では未確認） |
| ATA | `EFI_ATA_PASS_THRU_PROTOCOL` で IDENTIFY DEVICE | 第2段階で対応 |
| NIC | PCI のネットワーク機器（クラス 02xxxx）ごとに部品を作り、恒久 MAC は `EFI_SIMPLE_NETWORK_PROTOCOL` の PermanentAddress（デバイスパスで PCI に対応付け）。UEFI のネットワークドライバが無い機器は MAC を「取得不可」と記録 | 第3段階で対応 |

- 第2段階の前に、UEFI シェルの `connect -r` と同じく全コントローラにドライバを接続します（高速起動の PC では NVMe / AHCI のドライバが未起動のことがあるため）。プロトコルは読み取り専用の GetProtocol で開き、既存のドライバは切り離しません。
- 未実装の取得元はレポートに `not_implemented` と記録します。`diff` はその部品を「片側のみ」ではなく「確認不能（収集していない）」として扱い、取得元ごとに1行でまとめて表示します。
- 実行方法：`hwpassport.efi` を USB に置き、起動メニューから起動します。SystemRescue の USB なら GRUB の `boot/grub/custom.cfg` にメニュー項目（`chainloader /EFI/hwpassport/hwpassport.efi`）を追加するのが簡単です。結果は起動した USB の `\hwpassport\uefi-<日時>.json` と `...-smbios.bin`（`dump-smbios` と同じ形式）に保存します。USB 以外には書き込みません。
- **セキュアブート**：署名の無い `.efi` は、セキュアブートが有効な PC では起動できません。収集の間だけ無効にする、shim と MOK で署名する、現場の鍵を登録して署名する、のいずれかが必要です（検証用PC・開発PCはともに無効）。
- 収集時刻は UEFI の RTC の値です。RTC が UTC か現地時刻かは UEFI からは分からないため、ファームウェアが時差 0 を報告した場合だけ末尾に `Z` を付けます。
- 実機確認（2026-12-06、検証用PC LIVA Z PLUS、AMI UEFI 2.5）：生SMBIOS 87 構造が Windows・Linux とバイト一致。CPUID・TPM（INTC、RSA EK の公開鍵と Name）を含む 64 属性が一致、不一致 0。判定は `partially_verified`（PCI などを未収集のため）。結果は `samples/target-73/v09-uefi/`。
- 第2段階の実機確認（同日、検証用PC）：PCI 21 ファンクション・SATA 1 台を取得。Linux との比較で **一致 240、不一致 0**（PCI のヘッダタイプ・DSN・ブリッジのサブシステム ID も Linux と一致。Windows 10 は DSN を公開しないため Windows とは DSN が確認不能になるだけで、不一致 0）。PACCOR 形式の出力は PACCOR（Linux 版・Windows 版）と 30 部品中 27 部品が一致し、違いは NIC 3 部品の MAC アドレス（第3段階で対応予定）と、Windows 形式での DSN（PACCOR の Windows 版は Windows 10 では DSN を出さない）だけ。
- 第3段階の実機確認（同日、検証用PC）：NIC 3 台を Linux と同じ ID で検出し、有線／無線の区別も一致。ただしこの PC はファームウェア設定で UEFI のネットワーク機能（Network Stack）が無効なため UEFI のネットワークドライバが 0 台で、恒久 MAC は 3 台とも「取得不可」。Linux との比較は一致 243、識別値の不一致 0（相違 3 件は OS 依存のインターフェース名）、判定 `partially_verified`。MAC を UEFI で読めるかは、Network Stack を有効にした PC で要確認。
- MAC の取得確認（同日、検証用PC）：この機種（AMI Aptio）では「ブート」→「PXE OpROM を起動」を [有効] にすると、オンボード有線 LAN 2 ポートの UEFI ネットワークドライバが読み込まれ（3 台中 2 台）、恒久 MAC（と現在の MAC）が Linux と一致。Wi-Fi（Intel AC 3165）には UEFI ドライバが無く取得不可のまま。PACCOR の Linux 版とは 30 部品中 29 部品が一致し、違いは Wi-Fi の WLANMAC のみ（`export-paccor` が警告を表示）。起動順はネットワークが最後のため、この設定で起動経路は変わらない。
- 開発PC での実機確認（同日、MSI Creator P100X、Infineon SLB9670 dTPM、NVMe、AHCI モード）：SMBIOS 97 構造（違いは CPU の現在クロックの1バイトのみ）、PCI 29 ファンクション（Thunderbolt 配下も同じ接続経路 ID、DSN 7 件も一致）、**NVMe（WDC SN730）の Identify**、SATA HDD、TPM（IFX、RSA EK と EK 証明書、`PF binding: ready`）を取得し、Linux との比較で識別値の不一致 0（一致 351）。有線 LAN（RTL8125）は UEFI ドライバがあり MAC も一致、Wi-Fi（AX201）は取得不可。PACCOR の Windows 版とは 40 部品中 39 部品（NVMe・DSN を含む）、Linux 版とは比較できる 11 部品すべてが一致し、違いは Wi-Fi の MAC のみ。Windows との比較は、Windows にだけ見える USB Wi-Fi のため `inconsistent`（環境の違い）。

## 使い方

```powershell
hwpassport capabilities                          # この環境で読めるソースの一覧
hwpassport collect -o windows.json               # 収集（Linux では root で実行）
hwpassport diff windows.json linux.json          # OS間の比較（--all で全属性、--json で機械可読）
hwpassport profile --portable windows.json linux.json   # PF証明書に採用できる属性の判定
hwpassport dump-smbios -o smbios.bin             # 生SMBIOSテーブルの保存
hwpassport collect --smbios-dump smbios.bin      # 保存したテーブルを別環境で解析
hwpassport pf-check report.json --ca-dir ca\     # PF証明書を TPM に結び付けられるか（EK + EK証明書 + チェーン検証）
hwpassport attach-ek-cert report.json ek.der --ca-dir ca\ -o report2.json   # 外部で入手した EK 証明書をオフラインで照合・検証して添付
hwpassport export-paccor report.json -o components.json --holder-cert-out ek.pem   # PACCOR 用の部品リストと EK 証明書を書き出し
```

### PACCOR 形式への変換（v0.7〜、`export-paccor`）

レポートを PACCOR の hardware manifest（componentlist）JSON に変換します。出力は `paccor certgen --components-json components.json --holder-cert ek.pem ...` にそのまま渡せます。目標は、**PACCOR 自身の収集ツール（.NET の SMBIOS / PCIe / Storage プラグイン）が出す文字列と同一にすること**です。そうすれば、`paccor validate` での照合でも一致します。

| 部品 | レジストリ | 作り方 |
|---|---|---|
| SMBIOS（Type 0/1/2/3/4/17/39/43） | `2.23.133.18.3.3` | レポート内の生SMBIOS構造から PACCOR と同じ規則で再構成します。文字列はトリムせず、16進は大文字です。クラス値は `00`+Type+副値、FIELDREPLACEABLE は同じビット判定です。空スロットのメモリは除外します |
| PCIe（全ファンクション） | `2.23.133.18.3.4` | 製造元 `VVVV:SSSS:`、型番 `DDDD:ssss:`、リビジョン `XX`、クラス `00`+クラスコードです。DSN があれば SERIAL `DSN16桁:` を付けます。ブリッジのサブシステム欄は `--paccor-os` で切り替えます（下記）。NIC には恒久MACを `ETHERNETMAC` / `WLANMAC`（12桁大文字）で付けます |
| ATA | `2.23.133.18.3.5` | 製造元は WWN の OUI、シリアルは `シリアル:WWN固有部`、クラスは `000000`+フォームファクタ2桁（未報告なら `00`）です |
| NVMe | `2.23.133.18.3.5` | 製造元 `VID:SSVID:OUI`、シリアル `FGUID:SN:SUBNQN`、リビジョン `VER:FR` です |

- 空の値は出力しません（PACCOR が使う protobuf JSON と同じです）。PLATFORM は SMBIOS Type 1 から作ります。
- 完全に再現できない部分は、推測で埋めずに警告として表示します。
  - PCIe の VPD：未収集です（PACCOR も Linux でのみ読みます）。
  - Windows で収集したレポートを `--paccor-os linux` で出す場合のヘッダタイプ：クラスコードから推定します。
  - ATA のフォームファクタ：IDENTIFY word 168 で代用しています。
- **PACCOR 自身が OS によって異なる文字列を出します**。Windows 版はブリッジのサブシステム ID をハードウェア ID の `SUBSYS_` から入れ、Linux 版はヘッダタイプ≠0 なら空にします。証明書を作った側の OS に合わせて `--paccor-os linux|windows`（既定 linux）を指定してください。hwpassport のレポート自体は両 OS で同じ値なので、どちらの形式でもどちらの OS のレポートからでも出せます。
- PCIe の DSN（v0.8〜）：Linux は構成空間の DSN 拡張機能（要 root）、Windows は `DEVPKEY_PciDevice_SerialNumber`（管理者不要）から取得し、どちらも lspci と同じ表記（下位DW・上位DW を little-endian の 64 ビット値として）でレポートに入れます。開発PCで 7 デバイスとも両 OS で一致しました。PACCOR は OS によって DSN を逆の並びで書く（Windows はメモリ上のバイト順、Linux は 64 ビット値）ため、その違いは `--paccor-os` で吸収します（Windows 形式は PcieCli.exe と照合済み、Linux 形式は PACCOR のソースに基づく）。
- 実機確認：検証用PCの Windows 版・Linux 版レポートから出力した JSON はバイト単位で一致しました（30 部品）。開発PCでは `--holder-cert-out` が Infineon の EK 証明書を PEM で書き出し、元の証明書と一致しました。
- **PACCOR 2.0r19 との突き合わせ（2026-12-05、開発PC・Windows）**：同梱の `SmbiosCli.exe` / `PcieCli.exe` の出力と `export-paccor --paccor-os windows` の出力を比較し、**36 部品すべてが文字列単位で一致**しました（SMBIOS 9：BIOS・システム・ボード・筐体・CPU・メモリ2・Type 39・TPM、PCIe 27：DSN 付き 7、NIC の MAC 付き 1）。レジストリ OID は .3.3 / .3.4 / .3.5 をすべて実出力で確認しました。
- **PACCOR 本体での証明書生成・照合（2026-12-05、PACCOR 2.0r19 + Temurin JDK 25、開発PC）**：
  1. `export-paccor --paccor-os windows --holder-cert-out ek.pem` の出力を、`paccor certgen`（`--finalize`）と `assemble` に通し、テスト用 CA（RSA 2048）で署名した PF証明書（属性証明書 v1.1、36 部品）を作成しました。Holder は TPM の EK 証明書（Infineon CA 042）を指しています。
  2. その証明書を、**PACCOR 自身の収集結果**（`SmbiosCli` / `PcieCli`）で `paccor validate` にかけ、`Component validation: OK` / `Platform Certificate validation: OK` になりました。
  3. 反対の確認として、DIMM のシリアルを1文字変えた部品リストでは FAILED になりました。`--paccor-os linux` で出した部品リストでは、PCI ブリッジ7件の相違で FAILED になりました。つまり、照合は文字列単位で効いており、作成側と照合側の OS 形式を合わせる必要があります。
- **検証用PC（LIVA Z PLUS、Windows・管理者）での突き合わせ**：PACCOR の `SmbiosCli` / `PcieCli` / `StorageCli` と PLATFORM 収集スクリプトの出力に対し、**PLATFORM と 30 部品（SATA SSD を含む）がすべて一致**しました。
  - 当初は ATA のクラス値だけが違っていました。PACCOR はフォームファクタ未報告でも `00` を付けて `00000000` とするため、hwpassport もそれに合わせました。
  - この出力から作った証明書も、PACCOR 自身の収集結果で `validate` OK でした。この PC は EK 証明書が無い（Intel PTT）ため、Holder にはテスト CA で作ったダミー証明書を使いました。
  - 開発PCの PLATFORM も、管理者権限で動かした PACCOR スクリプトの出力と一致しました。開発PCのディスクは Intel RST の RAID 配下にあり、PACCOR も hwpassport もストレージを取得しません（両者 0 件で一致）。
- **Intel RST（RAID モード）配下のディスク（v0.8〜）**：RST は全ディスクを BusTypeRAID として見せ、通常の Identify 問い合わせに応じません。
  - SATA ディスク：コントローラの SCSI ポート（`\\.\ScsiN:`）に CSMI（`GET_PHY_INFO` → `STP_PASSTHRU` で ATA IDENTIFY）を発行して読みます。RAID ボリュームを組んでいても、構成する物理ディスクを1台ずつ読めます。開発PC（RST Premium 17.8）で HDD（ST2000LM015）のシリアル・型番・FW・容量・WWN を取得し、Windows 自身の表示と一致しました。Linux では同じディスクが ahci 経由で見え、全属性が一致しました（2026-12-06）。
  - RST で隠された（リマップされた）NVMe は**収集しません**。Intel 独自のパススルー（`IntelNvm`）は Windows にしか無く、Linux からはデバイス自体が見えないため、OS 間で突き合わせられないからです（警告として表示します）。
  - PACCOR の Windows 版は RAID 配下の SATA ディスクを読みません（ATA は Ata/Sata バスのみ対応）。そのため、PACCOR（Windows）で作った証明書とは、この部品の分だけ食い違います。
- **開発PCでの Linux 突き合わせ（2026-12-06、SystemRescue 13.03）**：
  - 生SMBIOS 97 構造がバイト一致。PCIe の DSN・ヘッダタイプ・サブシステム ID、RST 配下の SATA HDD（Windows は CSMI、Linux は ahci）がすべて両 OS で一致。
  - PACCOR の Linux 版（`SmbiosCli` / `StorageCli` / PLATFORM）の出力と `export-paccor --paccor-os linux` が完全一致（SMBIOS 9・ストレージ 1・PLATFORM）。PACCOR の Linux 版 `PcieCli` は、VPD を持たないデバイス（RTL8125）の `/sys/.../vpd` 読み取りエラーで全体が止まり、PCIe を出力しなかった（PACCOR 側の不具合）。
  - Linux のカーネルは「remapped NVMe devices を 1 台検出（RAID→AHCI に切り替えないと使えない）」と報告。RST 配下の NVMe を収集対象外にした根拠。
  - Thunderbolt 配下の USB コントローラのバス番号が OS で違った（Windows `06:00.0` / Linux `3a:00.0`。ホットプラグ用ブリッジ配下のバス番号は OS が割り当てる）。これを受けて、PCI 部品の ID を接続経路ベースに変更した（下記「PCI 部品の ID」）。Wi-Fi の差は、Windows で内蔵 AX201 が無効、Linux に USB Wi-Fi のドライバが無いという環境の違い。
  - 接続経路 ID に変えたあとの再比較（2026-12-06）：一致 298、相違 5 はすべて OS 依存・動的な項目（インターフェース名、現在の MAC、`bus_address`、CPU の現在クロック）。片側のみは USB Wi-Fi（Realtek 8912AU、Linux にドライバが無い）の 4 項目だけ。Windows 側では構成空間を読めないため、ヘッダタイプは「確認不能」になります（一致扱いにはしない）。
- **検証用PC（LIVA Z PLUS）での再確認（2026-12-06、v0.8・接続経路 ID）**：
  - Windows 10：PACCOR の Windows 版（SMBIOS / PCIe / ストレージ / PLATFORM）と `--paccor-os windows` の出力が 30 部品・PLATFORM とも一致。
  - Linux（SystemRescue）：PACCOR の Linux 版（今回は `PcieCli` も正常終了）と `--paccor-os linux` の出力が 30 部品（PCIe 21 を含む）・PLATFORM とも一致。DSN 付きの PCIe 文字列（Linux 形式）もこれで実機確認。
  - Windows と Linux の比較：生SMBIOS 87 構造がバイト一致、PCI の ID（接続経路）も全件一致。相違は NIC のインターフェース名（OS 依存）と、Wi-Fi（Intel AC 3165）・Realtek NIC の DSN だけ。
  - DSN の相違の原因：Windows 10 22H2 は `DEVPKEY_PciDevice_SerialNumber` をどのデバイスにも出さない（PACCOR の Windows 版も同じく DSN を出さない）。これを「DSN なし（absent）」と記録していたのは誤りのため、どのデバイスにもこのプロパティが無い場合は「取得不可（unavailable）」とするよう修正した。修正版で検証用PCの Windows 10 を取り直し、DSN が「取得不可」になって `diff` の判定が `inconsistent` から `partially_verified` に変わることを確認した（PACCOR の Windows 版との 30 部品一致も維持）。Windows 11 では従来どおり取得できる。
  - 結果：Windows 10 で作った PF証明書（PACCOR の Windows 版）と Linux で作った証明書は、DSN を持つデバイスの SERIAL の有無で食い違う。作成側と照合側の OS（と Windows のバージョン）を揃える必要がある。
- **NVMe の実機検証（2026-12-06、開発PC を AHCI モードに変更）**：WDC PC SN730（stornvme）の Identify を取得し、PACCOR の Windows 版 `StorageCli` の文字列と完全一致（クラス `02010802`、製造元 `15B7:15B7:001B44`、SERIAL `FGUID:SN:SUBNQN`、REVISION `VER:FR`）。SMBIOS・PCIe・ストレージ・PLATFORM の計 40 部品がすべて一致。
  - この PC（Windows 11、storahci）では SATA HDD への ATA の protocol-specific 問い合わせがエラー 1（ERROR_INVALID_FUNCTION）で失敗したため、`IOCTL_ATA_PASS_THROUGH` による IDENTIFY DEVICE を予備の経路として追加した（PACCOR も ATA パススルーを使う）。
- **NVMe の Linux 突き合わせ（2026-12-06、開発PC・AHCI モード）**：Linux（SystemRescue）からも NVMe が見えるようになり、hwpassport の NVMe 属性（シリアル・型番・FW・OUI・容量・VER・FGUID・SUBNQN）が Windows と全件一致。PACCOR の Linux 版 `StorageCli` の NVMe・SATA の文字列も Windows 版と同一で、`--paccor-os linux` の出力と SMBIOS・ストレージ・PLATFORM の計 11 部品が一致。PACCOR の Linux 版 `PcieCli` はこの PC では今回も VPD 読み取りエラーで止まった。Windows と Linux の比較は一致 323、相違 4 はすべて OS 依存の項目（NIC 名・現在の MAC・`bus_address`）、片側のみは USB Wi-Fi（Linux にドライバ無し）。保存先：`samples/dev-p100x/`。

### EK 証明書とオフライン運用（v0.5〜）

PF証明書は EK 証明書（発行者・シリアル）を参照して TPM に結び付けます。作成現場は**完全オフライン**を前提とし、ネットワーク取得には依存しません。

| `pf-check` の結果 | 意味 | 対応 |
|---|---|---|
| `ready` | EK と、その EK を証明する EK 証明書がそろっている（`certificate: tpm_nv` は TPM 内から、`attached` は持ち込み） | そのまま PF 作成へ |
| `ek_certificate_missing` | EK はあるが EK 証明書が無い。Intel PTT / AMD fTPM は証明書を TPM 内に持たず製造元がオンライン配布する | 現場外で入手した証明書を `attach-ek-cert` で添付。入手できなければ PF 作成の対象外 |
| `ek_certificate_mismatch` | 証明書はあるが、TPM 内の EK と公開鍵が一致しない | 証明書の取り違え・TPM 交換を疑う |
| `no_ek` | 永続 EK が無い（本ツールは EK を生成しない） | — |
| `no_tpm` | TPM 2.0 を読めない | — |

- `attach-ek-cert` は DER / PEM を受け付け、**証明書の公開鍵がレポート内の EK 公開鍵と一致した場合のみ**添付します（別機の証明書は拒否）。照合はレポートだけで行うためオフラインで完結します。
- 添付した証明書は `attachments` に、出所（`attached:<ファイル名>`）付きで保存します。ハードウェアの観測値（`components`）とは混ぜず、`diff` の比較対象にもしません。

#### EK 証明書のチェーン検証（v0.6〜、`--ca-dir`）

- `--ca-dir DIR` を付けると、EK 証明書 → 中間CA → ルートCA の署名をオフラインで検証します。DIR 配下（サブフォルダ含む）の `.crt` / `.cer` / `.der` / `.pem` を読み込み、**自己署名の証明書だけを信頼の起点（トラストアンカー）**とします。ツールに CA は内蔵していません。何を信頼するかは、DIR に置く CA で運用者が決めます。
- 対応する署名方式は RSA PKCS#1 v1.5（SHA-256/384/512、および SHA-1）と ECDSA（P-256/P-384/P-521、SHA-256/384/512）です。SHA-1 は古い TPM の CA で使われているため受け付けますが、必ず警告を表示します。RSASSA-PSS は未対応で、`invalid` として理由を表示します。
- Microsoft の TrustedTpm.cab（2026-11-17 版、9 社・2,586 証明書、Microsoft の署名を確認して展開）を DIR にした確認：開発PCの RSA / ECC の EK 証明書はどちらも `trusted`。CA 集の全証明書を同じ CA 集で検証すると、2,546 点が `trusted`（うち 46 点は SHA-1 の警告付き）、40 点が `incomplete`（発行元の CA が CA 集に含まれていない。例：AMD の一部の中間 CA）、`invalid` は 0。RSASSA-PSS の証明書は含まれていなかった。全件確認は `HWP_CA_DIR=<展開先> cargo test -p hwpassport-core --test ca_bundle -- --ignored --nocapture` で再実行できる。
- 結果は次の3つです。
  - `trusted`：ルートまで署名がつながった
  - `incomplete`：途中の CA が DIR に無い
  - `invalid`：署名不一致、または CA でない証明書が発行元になっている
- `pf-check` は `trusted` 以外なら終了コード 1 を返します。`attach-ek-cert --ca-dir` は `trusted` でなければ添付しません。
- 有効期限は、レポートの収集時刻を基準に警告として表示します（期限切れの扱いは運用ポリシーで判断）。
- CA 証明書は現場の外で用意して持ち込みます。各社 PKI（例：Infineon は EK 証明書の AIA に記載された `pki.infineon.com`）から取得するか、Microsoft が配布する TPM 製造元 CA 集（TrustedTpm.cab）を展開したフォルダをそのまま DIR に指定する想定です。
- 実機確認：開発PC（Infineon SLB9670）の EK 証明書が `Infineon OPTIGA(TM) TPM 2.0 RSA CA 042` → `Infineon OPTIGA(TM) RSA Root CA` で `trusted` になりました。ルートCAを外すと `incomplete` になり、添付も拒否されます。公開 CA 証明書2点は `crates/core/testdata/` に同梱し、単体テストで実署名を検証しています。
- 任意の証明書の検証（v0.9〜）：`hwpassport verify-cert CERT --ca-dir DIR [--at 時刻]`。レポートに結び付いていない証明書（例：EK の鍵が TPM に常駐していない ECC の EK 証明書）もチェーン検証できます。終了コード 0 = trusted、1 = それ以外。
- ECDSA の実機確認（2026-12-06）：開発PCの ECC EK 証明書（P-256、ecdsa-with-SHA256）が `Infineon OPTIGA(TM) TPM 2.0 ECC CA 042`（P-256）→ `Infineon OPTIGA(TM) ECC Root CA`（P-384、ecdsa-with-SHA384）で `trusted` になり、OpenSSL の `openssl verify` の結果とも一致しました。ルートなし・RSA の CA 集のみでは `incomplete`、署名を1バイト改変すると `invalid`。ECC の公開 CA 証明書2点も `crates/core/testdata/` に同梱し、単体テストで P-384 の実署名を検証しています。

### diff の生SMBIOS比較（v0.2〜）

レポートには SMBIOS の各構造の生バイト列（`raw_smbios`、構造ごとの type / handle / offset / hex）が埋め込まれ、`diff` は構造を (type, handle) で対応付けてバイト単位で比較します（`collect --no-raw` で省略可）。

```
raw SMBIOS table: 1 of 87 structures differ (86 identical)
  type 219 (OEM-specific) handle 0x0052: 1 byte(s) differ  [not used for attributes]
      +0x0e (formatted) 0x8b -> 0x86
```

生バイトの差は参考情報で、総合判定は正規化した属性で決まります。`[not used for attributes]` は属性抽出に使っていない構造（OEM独自など）の差であることを示します。

### diff の総合判定（終了コード：consistent=0、それ以外=1、エラー=2）

| 判定 | 意味 |
|---|---|
| `consistent` | 厳格属性（identity/product/configuration）がすべて一致し、他の変化もない |
| `consistent_with_changes` | 厳格属性は一致。BIOSバージョン等 `mutable` / `os_dependent` に変化あり（ポリシー判断が必要） |
| `partially_verified` | 矛盾はないが、取得不可で検証できない厳格属性がある |
| `inconsistent` | 厳格属性に不一致がある |

### profile --portable の推奨区分

| 区分 | 条件 |
|---|---|
| `certify` | 全レポートで `present` かつ同値、カテゴリが identity/product/configuration |
| `track` | 全レポートで同値だが `mutable`（変更管理の対象として記録） |
| `exclude` | 欠落・プレースホルダー・取得不可・値の相違、または `dynamic` / `os_dependent` |

## 実装状況（v0.10 = Phase 1 + CPUID + 生SMBIOS構造比較 + Phase 2 + Phase 3 + オフライン EK 証明書添付・チェーン検証・PACCOR 出力 + PCI 接続経路 ID・DSN・Intel RST/ATA パススルー + UEFI 版）

| ソース | Windows | Linux | 内容 |
|---|---|---|---|
| SMBIOS | ✅ `GetSystemFirmwareTable('RSMB')` | ✅ `/sys/firmware/dmi/tables/DMI`（要root） | Type 0/1/2/3/4/17/43（BIOS, システム, ボード, 筐体, CPU, DIMM, TPMデバイス） |
| CPUID | ✅ | ✅ | ベンダー、ブランド文字列、シグネチャ、ハイパーバイザービット |
| PCI | ✅ cfgmgr32（PnPインスタンスID の VEN/DEV/SUBSYS/REV、CompatibleIDs の CC_、CM_DRP_BUSNUMBER/ADDRESS/LOCATION_PATHS、`DEVPKEY_PciDevice_SerialNumber` の DSN） | ✅ sysfs `/sys/bus/pci/devices/*/{vendor,device,subsystem_*,revision,class}`、`config`（ヘッダタイプ・DSN、要root）、デバイスの実パス | 全ファンクションを接続経路（下記）で識別。値はすべて数値ID（表示名は使わない） |
| NVMe | ✅ `IOCTL_STORAGE_QUERY_PROPERTY`（Identify Controller, CNS=1）※要管理者 | ✅ `NVME_IOCTL_ADMIN_CMD`（Identify CNS=1） | シリアル、モデル、FW、IEEE OUI、総容量 |
| ATA/SATA | ✅ `IOCTL_STORAGE_QUERY_PROPERTY`（ATA IDENTIFY DEVICE）※要管理者。Intel RST の RAID モード配下は CSMI（STP パススルーで ATA IDENTIFY） | ✅ `SG_IO` ATA PASS-THROUGH(16) IDENTIFY | シリアル、モデル、FW、容量、WWN、回転数。文字列のワード単位バイト入替えは core で一括処理（`HDIO_GET_IDENTITY` はカーネルが入替え済みの値を返すため不使用） |
| NIC | ✅ `GetIfTable2` の `PermanentPhysicalAddress` + PnPInstanceId→PCI位置 | ✅ `SIOCETHTOOL` `ETHTOOL_GPERMADDR` + `/sys/class/net/*/device` | 恒久MAC（identity）、無線か否か。現在のMAC・インターフェース名は os_dependent。デバイスの裏付けが無い仮想インターフェースは除外し、同一デバイスの複数インターフェース（Wi-Fi Direct 等）は1つに集約 |
| TPM 2.0 | ✅ TBS `Tbsip_Submit_Command`（管理者不要） | ✅ `/dev/tpmrm0`（`/dev/tpm0` にフォールバック、要root または tss グループ） | 同一の生 TPM2 コマンド（GetCapability / ReadPublic / NV_ReadPublic / NV_Read、読み取りのみ）を core で組み立て・解析。製造元・ベンダー文字列・仕様版・FW版、EK 公開鍵と TPM Name（RSA 0x81010001 / ECC 0x81010002）、EK 証明書（NV 0x01C00002 / 0x01C0000A）の SHA-256・シリアル・発行者・有効期限、証明書と EK の公開鍵一致 |

**PCI 部品の ID（v0.8〜）**：`pci[ルートバス:デバイス.機能/デバイス.機能/...]` の形で、ルートバス上のデバイスから辿った接続経路を使います（例 `pci[00:1c.0/00.0/02.0/00.0]`）。バス番号はホットプラグ用ブリッジ（Thunderbolt など）の配下では OS が割り当てるため、同じデバイスでも OS によって変わります。接続経路はハードウェアの構成で決まるため、どの OS でも同じです。Linux はデバイスの sysfs 実パス、Windows は `CM_DRP_LOCATION_PATHS`（`PCIROOT(0)#PCI(1C04)#...`）から作り、ルートバス番号はファームウェアが割り当てた値を使います。バス番号は `bus_address` 属性（os_dependent）として残します。NIC（`nic[...]`）も同じ ID を使います。v0.8 より前のレポートとは、ルートバス以外の PCI 部品の ID が変わるため、そのままでは `diff` で対応付けられません。開発PCでは、Windows で作った経路と、Linux の lspci が示すブリッジ構成から辿った経路が一致することを確認しました。Linux（SystemRescue）でも実行し、27 ファンクションすべてが Windows と同じ ID になりました（Thunderbolt 配下の USB コントローラは両 OS とも `pci[00:1c.0/00.0/02.0/00.0]`、`bus_address` だけが `06:00.0` / `3a:00.0` と異なる）。

正規化ルールの例：SMBIOS文字列は前後の空白・NULのみ除去（大文字小文字は保持）、UUIDは SMBIOS 2.6 以降のリトルエンディアン規則で整形、メモリ容量は拡張サイズフィールドを含めてバイト数に換算、`To Be Filled By O.E.M.` 等の既知のダミー値は `placeholder` として識別に使わない。MACアドレス・PCI ID の表記ゆれ吸収関数も `core::normalize` に用意済み。

## ビルド

```powershell
cargo test --workspace
cargo build --release
```

注意（Windows + GNU ツールチェーン）：mingw のリンカーは日本語を含むパスに出力できないため、ASCII のみのビルド出力先を指定してください。

```powershell
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\hwpassport-target"
```

Linux 用の静的バイナリは Windows 上からクロスビルドできます（追加の C ツールチェーン不要）:

```powershell
rustup target add x86_64-unknown-linux-musl
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
cargo build --release --target x86_64-unknown-linux-musl
```

UEFI 版（`hwpassport.efi`）は UEFI ターゲットでビルドします（通常の `cargo build` / `cargo test` の対象外）:

```powershell
rustup target add x86_64-unknown-uefi
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

配布物と実機検証手順は `dist/` を参照。

## 実機検証結果（2026-12-05、ECS LIVA Z PLUS / SMBIOS 3.0）

Windows 10 22H2 と Linux（SystemRescue 13.03）で収集・比較:

- 正規化属性：一致 53 / **不一致 0** / プレースホルダー 13 / 取得不可 1（ROMサイズ：ファームウェアが拡張フィールドを指すが SMBIOS 3.0 構造に存在しない）
- 生SMBIOSテーブル：87構造中 86 が完全一致。**OEM独自の Type 219（handle 0x0052）+0x0e の 1 バイトのみ相違**（Windows `0x8b` / Linux `0x86`）。追加で計5回の起動を比較した結果：

  | # | 起動 | +0x0e | 生テーブル |
  |---|---|---|---|
  | 1 | Windows（検証開始時点の起動。直前の状態は不明、高速スタートアップ有効） | `0x8b` | 他と1バイト差 |
  | 2 | Linux USB（Windows から再起動） | `0x86` | 基準 |
  | 3 | Linux USB（Linux から再起動） | `0x86` | 2 と完全一致 |
  | 4 | Windows（Linux から再起動） | `0x86` | 2 と完全一致 |
  | 5 | Windows（Windows から再起動、更新プログラム適用） | `0x86` | 2 と完全一致 |
  | 6 | Windows（`shutdown /s` で完全シャットダウン → 電源ボタンで起動） | `0x80` | 5 と1バイト差 |
  | 7 | Windows（`shutdown /s /hybrid` 高速スタートアップ → 電源ボタンで起動） | `0x80` | 6 と完全一致 |

  → **OS にも起動経路にも依存しない**。同じ電源遷移の後は Windows・Linux とも生テーブルが完全一致した。値は直前の電源遷移の種類を表すとみられる（上位ビット `0x80` 固定、下位4ビットが 電源オフ（S5/S4）からの起動=`0`／再起動=`6`）。#1 の `b` は高速スタートアップ由来ではなく、それ以外の遷移（スリープ復帰・AC電源断・強制電源オフ等）によるものとみられるが未特定
- 教訓：生テーブル全体のハッシュを証明対象にすると同一ハードでも不一致になる。規格定義フィールドの抽出・正規化が必要。

### Phase 2（PCI / ストレージ / NIC）

同じ LIVA Z PLUS で Windows 10（管理者）と SystemRescue 13.03（root）から収集（`samples/target-73/windows-p2.json` / `linux-p2.json`）:

- 33 コンポーネント・213 属性。**一致 194 / 不一致 3（すべて os_dependent のインターフェース名：`イーサネット`↔`enp0s31f6` 等）**／取得不可 1（上記ROMサイズ）
- PCI 21 ファンクション：vendor/device/subsystem/revision/class が全件一致（Windows は CompatibleIDs の `CC_xxxxxx`、Linux は sysfs `class` から取得）
- SATA SSD（TS512GMTS430S）：シリアル・モデル・FW・容量・WWN・回転数が全件一致
- NIC 3 枚（Intel I219-V / Intel AC 3165 / Realtek）：PCI 位置と恒久MACが全件一致
- 生SMBIOS の差は Type 219 +0x0e の `0x80`（Windows：完全シャットダウン後の起動）→`0x86`（Linux：再起動後）のみで、上表の電源遷移の規則どおり
- NVMe は検証機に無いため、開発PC（AHCI モード）で別途検証した（上記「NVMe の実機検証」）

### Phase 3（TPM 2.0）

同じ LIVA Z PLUS（Intel PTT、ファームウェア 11.6.20.1221）で、Windows（TBS）と SystemRescue（`/dev/tpmrm0`）から収集（`samples/target-73/windows-p3.json` / `linux-p3.json`）:

- TPM 属性（manufacturer `INTC`、vendor string、仕様 1.16、FW 版）と **RSA EK（0x81010001）の公開鍵・TPM Name が完全一致**
- EK 証明書は TPM NV（0x01C00002 / 0x01C0000A）に**存在しない**（両 OS とも `absent`）。Intel PTT では EK 証明書をオンライン（Intel）から取得する方式のため想定どおり
- 全体：38 コンポーネント・227 属性、一致 205 / 不一致 3（NIC のインターフェース名のみ）。今回は両 OS とも「再起動後」の起動のため、**生SMBIOS は 87 構造すべてバイト一致**
- 開発PC（Infineon SLB9670 dTPM）では RSA/ECC の EK 証明書が NV にあり、発行者・シリアル・有効期限を取得、`matches_ek_public_key = true`（証明書の公開鍵と TPM 内の EK が一致）を確認

## 次のステップ

1. UEFI 版：UEFI ドライバの無い Wi-Fi / USB NIC は UEFI では MAC を取得できない（PF 証明書に入れる場合は OS 版で収集する）。セキュアブート有効の PC で動かすための署名（必要になった場合）。
2. RSASSA-PSS 署名への対応（必要になった場合。TrustedTpm.cab には含まれていない）。
3. PCIe VPD の収集（Linux）。PACCOR の Linux 版は VPD を持つデバイスで文字列の末尾に VPD を付けるため、そうしたデバイスがある PC では `--paccor-os linux` の出力が一致しない。
4. （必要なら）Windows が保存した EK 証明書を `attach-ek-cert` 用のファイルとして書き出す補助コマンド（`export-ek-cert`）。
5. （任意）Type 219 の `0x8b` を生む電源遷移の特定。属性比較には影響しないため優先度低。 手がかり：検証用PCで BIOS 設定画面から「保存して終了」した直後の起動で `0x8b` を観測（2026-12-06）。

済んだもの（v0.9 まで）：UEFI 版の2台での実機確認（NVMe・Infineon TPM を含む）、UEFI 版の第3段階（NIC。ドライバが無い場合は MAC を取得不可として記録）、UEFI 版の第1段階（SMBIOS・CPUID・TPM、検証用PCで OS 版と一致）、UEFI 版の第2段階（PCI・NVMe・ATA、検証用PCで Linux と不一致 0）、TrustedTpm.cab での全件検証（P-521 / SHA-512 ECDSA と SHA-1 RSA に対応）、ECDSA（P-256 / P-384）の EK 証明書チェーンの実機検証、NVMe の実機検証（Windows・Linux・PACCOR 両 OS 版）、PACCOR 本体での `certgen` / `validate`、Linux 版 PACCOR との突き合わせ（PCIe は検証用PCで確認）、RST 配下 SATA の両 OS 突き合わせ、PCI の接続経路 ID。

## 検証データ

- `samples/target-73/`：検証用PC（ECS LIVA Z PLUS、Intel PTT）。`v08-windows/`・`v08-linux/` が v0.9 形式（接続経路 ID）の最新、それ以外は旧形式。
- `samples/dev-p100x/`：開発PC（MSI Creator P100X、Infineon SLB9670、AHCI モード）。`windows-ahci/`・`linux-ahci/` に hwpassport のレポートと PACCOR の収集ツールの出力。
- PACCOR との比較：`tools/paccor-compare.ps1 <フォルダ>`（フォルダ内の `Smbios.txt` / `Pcie.txt` / `Storage.txt` と `ours.json` を部品単位で比較）。
- ※ いずれも実機のシリアル番号・UUID・EK 証明書を含みます。共有する場合は取り扱いに注意してください。
