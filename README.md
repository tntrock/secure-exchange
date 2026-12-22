# secure-exchange

[English](README.en.md)

[![CI](https://github.com/tntrock/secure-exchange/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tntrock/secure-exchange/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tntrock/secure-exchange/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/tntrock/secure-exchange/security/code-scanning)
[![codecov](https://codecov.io/gh/tntrock/secure-exchange/graph/badge.svg)](https://codecov.io/gh/tntrock/secure-exchange)
[![Go version](https://img.shields.io/github/go-mod/go-version/tntrock/secure-exchange?logo=go)](go.mod)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)](web/package.json)
[![License: AGPL-3.0](https://img.shields.io/github/license/tntrock/secure-exchange)](LICENSE)

自架的安全檔案交換系統，開源（AGPL-3.0）。單一 Go 執行檔（內嵌網頁介面）、以 PostgreSQL 存放中繼資料、檔案內容存放於本機磁碟或 S3 相容儲存。

## 功能

- **加密儲存：** 支援超大檔案的可續傳上傳（tus）；檔案在寫入磁碟或 S3 之前一律先加密（AES-256-GCM，每個檔案一把金鑰，再由主金鑰包裝）；`rotate-keys` 子命令可將已存資料換到新的主金鑰。
- **登入：** 本機帳號（argon2id 密碼）、網域帳號（LDAP/AD）與單一登入（OIDC，如 Entra ID）；可選的 TOTP 雙因素驗證，速率限制。
- **一次性分享：** 將檔案分享給指定收件人，每位收件人以 email 一次性驗證碼驗證；支援期限、檢視次數、IP 限制、撤銷與通知。
- **線上檢視：** 文件、圖片與影片以伺服器端產生的頁面圖片與影片片段呈現，可依收件人加上浮水印；轉檔在隔離的 worker 容器中進行。
- **Outlook 外掛：** 寫信時把附件換成安全連結。
- **檔案版本：** 上傳新版後，原有連結自動提供新版，舊版保留可還原。
- **閱讀並確認：** 分享可要求收件人先同意一段文字才看得到檔案，並可匯出含時間與 IP 的確認紀錄。
- **專案空間：** 員工與廠商在專案期間共用同一組檔案，可設角色、期限與浮水印；到期後廠商立即無法進入。
- **外洩應變：** 管理員輸入人員、檔案或 IP，即可看到影響範圍（分享、專案空間、收件人、登入、活動），並一鍵撤銷。
- **下載追蹤標記與溯源：** 收件人的每次下載都有追蹤碼，並依檔案類型嵌入標記；管理員可在「溯源查詢」頁把外流檔案追回收件人。
- **上傳請求：** 以連結向沒有帳號的人收取檔案，上傳者以 email 驗證碼驗證。
- **表單：** 對外調查表單，指定名單以 email 驗證碼填寫，或公開連結任何人可填；回覆加密存放於系統內，可看統計並匯出 CSV（已防公式注入），附件經病毒掃描。
- **廠商帳號：** 供長期合作的外部人員使用，密碼加上強制雙因素驗證，有「與我分享」清單，並可直接上傳檔案給員工。
- **病毒掃描：** 所有外部上傳都經 ClamAV 掃描，感染的檔案會被隔離。
- **強制規則：** 管理員在「規則」頁統一設定禁止下載、強制浮水印、Email 網域與外部 IP 限制、期限與大小上限、儲存配額和保存天數，立即生效並套用到既有分享。
- **每月報告：** 每月寄給管理員分享量、即將到期的廠商、沒人開啟的分享與儲存趨勢。
- **通知其他系統：** 外部上傳、掃毒結果、表單回覆與異常警示可透過 webhook 通知 Teams、Slack 或自家系統。
- **稽核：** 所有變更都寫入以金鑰保護的雜湊鏈稽核紀錄，可驗證、匯出 CSV，並以 syslog 轉送到 SIEM；管理員可瀏覽全站分享。
- **異常警示：** 大量存取檔案、連續登入失敗、從新的網路登入時，列在管理頁並寄信通知。
- **API token 與命令列工具：** 管理員開放後，員工可建立限定權限與期限的個人 token，搭配 `sxcli` 在程式中上傳（可續傳）、下載與分享；無法使用管理員功能，每個動作都記入稽核。
- **自動清除：** 依保存天數自動刪除已結束分享的檔案，並每小時清理過期的工作階段、驗證碼與未寄出郵件。
- **介面：** 網頁介面支援繁體中文與英文。

操作說明請見[使用者手冊](docs/user-manual.md)與[管理員手冊](docs/admin-manual.md)。

## 快速部署

需要 Docker（含 Compose），以及指向本主機的網域名稱（開放 80/443 埠）。Caddy 會自動申請 TLS 憑證。映像檔取自 `ghcr.io/tntrock/secure-exchange`（app 與 worker），不需在本機建置。

**方式 A：從最新的 Release 下載部署檔**

```sh
mkdir secure-exchange && cd secure-exchange && mkdir certs
B=https://github.com/tntrock/secure-exchange/releases/latest/download
for f in docker-compose.yml env.example Caddyfile clamd.conf; do
  curl -fsSLO $B/$f && curl -fsSLO $B/$f.sha256
done
sha256sum -c *.sha256
cp env.example .env
```

**方式 B：git clone 後切到版本標籤**

```sh
git clone https://github.com/tntrock/secure-exchange.git && cd secure-exchange
git checkout $(git describe --tags --abbrev=0)   # 最新的版本標籤
mkdir -p certs
cp .env.example .env
```

`certs/` 會唯讀掛載進容器（放 LDAP／OIDC／syslog 的 CA 檔），用不到時可留空。接著：

```sh
# 編輯 .env：SX_DOMAIN、POSTGRES_PASSWORD、SX_WORKER_DB_PASSWORD、SX_MASTER_KEYS、初始管理員
openssl rand -base64 32      # 輸出值填入 SX_MASTER_KEYS=1:<金鑰>
docker compose pull
docker compose up -d
```

要從原始碼建置（開發或自行修改）時，改用 overlay：`docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`。

開啟 `https://<SX_DOMAIN>`，以 `SX_INIT_ADMIN_EMAIL` / `SX_INIT_ADMIN_PASSWORD` 登入。本機試用可設 `SX_DOMAIN=localhost`（使用 Caddy 本機 CA，`curl` 請加 `-k`）。原始碼中的 `scripts/smoke.sh`（需 git clone）會在用完即丟的環境做上傳／續傳／下載／分享／線上檢視的端對端檢查（需 Docker；已有 `.env` 時拒絕執行）。

主機 HTTPS 埠不是 443（`SX_HTTPS_PORT`）時，請在 `.env` 設定 `SX_BASE_URL=https://<網域>:<埠>`，否則信件連結與 OIDC 回呼網址會缺少埠號。

所有設定皆為環境變數；每個 `SX_*` 設定都在 `.env.example` 中說明。

## 電子郵件（SMTP）

分享邀請、驗證碼與通知都以電子郵件寄出，因此 SMTP 設定為**必填**（未設定 `SX_SMTP_HOST` 與 `SX_SMTP_FROM` 時程式無法啟動）。一般郵件中繼的 `.env` 範例：

```sh
SX_SMTP_HOST=smtp.example.com
SX_SMTP_PORT=587
SX_SMTP_USERNAME=apikey-or-user
SX_SMTP_PASSWORD=secret
SX_SMTP_FROM="Secure Exchange <noreply@example.com>"
SX_SMTP_TLS=starttls        # starttls（預設）、tls（隱式 TLS，通常為 465 埠）或 none
```

`SX_SMTP_TLS=none` 會以未加密方式寄信，只接受 `localhost`、`127.0.0.1` 與 `mailpit`，僅供本機測試。`SX_SHARE_MAX_DAYS`（預設 30）為分享期限的上限天數。

## 一次性分享

1. 在「分享」頁選擇檔案、輸入收件人的 email（最多 50 位），設定是否允許下載、期限（1 小時至 `SX_SHARE_MAX_DAYS`，預設 7 天），並可選填檢視次數上限、IP 限制與簡短附言。
2. 每位收件人會收到邀請信，內含分享連結 `https://<SX_DOMAIN>/s/<token>`。沒有密碼，也沒有免驗證連結：連結必須搭配一次性驗證碼才能使用。
3. 收件人開啟連結、輸入自己的 email 後，會收到 6 位數驗證碼（10 分鐘有效、僅能使用一次、最多嘗試 5 次）。驗證通過後可在 1 小時內檢視檔案。不在名單內的 email 會得到完全相同的回應，無法藉此探測名單。
4. 檢視次數上限計算的是驗證碼成功驗證的次數。每次請求都會重新檢查 IP 限制與撤銷狀態。
5. 可隨時撤銷整個分享或單一收件人，已開啟的連線會立即失效。也可對既有分享追加收件人（對方會收到自己的邀請信）。
6. 每位收件人第一次開啟分享（通過驗證）、以及第一次下載每個檔案時，你會收到通知信；之後的開啟與下載不再寄信。每個步驟都記錄於稽核紀錄。

設為「僅線上檢視」的分享，收件人以線上檢視（見下節）觀看檔案；下載按鈕與下載 API 對其停用。

本機開發時，`docker-compose.dev.yml` 內含 mailpit（SMTP 在 `:51025`，網頁介面在 `http://localhost:58025`）；`scripts/smoke.sh` 會在一個用完即丟的環境跑完整流程。

## 線上檢視

檔案可直接在瀏覽器中檢視，不必下載。瀏覽器收到的只有伺服器端產生的圖片與影片片段；檢視功能從不送出原始檔、PDF 或 Office 檔。

- **支援格式：** 文件逐頁轉成圖片（PDF、Word／Excel／PowerPoint 與 OpenDocument、RTF、CSV、純文字、Markdown、JSON／XML／YAML、記錄檔與常見原始碼、HTML）；圖片（JPEG、PNG、GIF、WebP、BMP、TIFF）；影片（MP4、MOV、M4V、MKV、WebM、AVI）轉為 H.264／AAC、最高 720p，以 HLS 串流。其他檔案仍可用允許下載的分享傳送。
- **預覽上限**（環境變數，見 `.env.example`）：`SX_PREVIEW_MAX_BYTES`（文件與圖片，預設 1 GiB）、`SX_PREVIEW_MAX_PAGES`（500）、`SX_PREVIEW_MAX_VIDEO_BYTES`（1.5 GiB）、`SX_PREVIEW_MAX_VIDEO_SECONDS`（7200）、`SX_RENDER_DPI`（110）。超過上限的檔案視為無法預覽。**容量規則：** 解密後的輸入檔與所有產出都放在 worker 的 `/work` tmpfs，而 tmpfs 會計入容器記憶體上限，因此須維持「*最大預覽輸入 + 產出 ≤ `/work` 大小（4 GiB）< `mem_limit`（6 GiB）*」，且不使用 swap。調高上限時，請一併調高 `docker-compose.yml` 中的 tmpfs 大小與 `mem_limit`；仍把 `/work` 寫滿的工作會視為無法預覽。
- **僅線上檢視的分享**需要預覽已完成：預覽仍在產生時不能加入該檔案；無法預覽的檔案只能放在允許下載的分享。
- **浮水印：** 分享開啟「浮水印」後，收件人看到的每一頁、每一個影片片段都帶有平鋪、半透明的一行文字：追蹤碼、時間（UTC）、IP 與收件人 email。浮水印於每次請求時繪製，不會快取。檢視自己的檔案時不加浮水印。

預覽由獨立的 **worker** 容器產生（`docker compose up -d` 會一併啟動）。它要以 LibreOffice、poppler 與 FFmpeg 處理不受信任的檔案，因此有以下隔離：

- **無對外網路：** 只接內部網路 `backend`（與 PostgreSQL、app 相連）和 `scan`（與 clamav 相連），無法連上網際網路。
- **最少的祕密與權限：** 環境變數只有它需要的項目（含主金鑰，但沒有 SMTP、LDAP、OIDC 或管理員密碼），並使用受限的資料庫帳號，讀不到密碼雜湊、登入工作階段與 token，也不能更改稽核紀錄。
- **根檔案系統唯讀；** 解密後的檔案與中間檔只放在 `/work` 的 tmpfs（`SX_WORKER_TMP`，4 GiB），每個工作結束即刪除。產生的頁面與片段在儲存前一律加密。
- **不使用 swap：** `memswap_limit` 等於 `mem_limit`，tmpfs 上的解密資料不會被換出到磁碟。若 `/work` 不是 tmpfs，worker 會拒絕啟動（`SX_WORKER_ALLOW_NON_TMPFS=1` 可略過此檢查，僅限開發使用）。
- **資源上限：** 記憶體 6 GiB（含 4 GiB tmpfs）、2 顆 CPU、512 個 process；移除所有 capabilities、`no-new-privileges`、以 uid 65532 執行。每個外部程式都有逾時。

**外部 S3：** 使用 `SX_STORAGE=s3` 且 S3 位於 compose 之外時，worker 需要能連到它。以 `docker-compose.override.yml` 讓它多接一個網路：

```yaml
services:
  worker:
    networks: [backend, scan, s3]
networks:
  s3: {}
```

這個網路會讓 worker 重新能對外連線，請在防火牆上限制為只能連到 S3 端點。

## 下載追蹤標記

分享收件人的每次下載，都會記錄一組新的 10 字元追蹤碼（`SX-<code>`）、收件人、IP 與時間，並在檔案上加標記，讓外流的副本可以追回來源。你自己下載自己的檔案不會加標記。標記方式依檔案類型與分享的「浮水印」設定而定：

| 類型 | 浮水印開 | 浮水印關 |
|---|---|---|
| PDF | `pdf_pages`：預覽頁面重新組成 PDF，加上可見與不可見浮水印；追蹤碼同時寫入中繼資料與隱藏文字層 | `pdf_meta`：原檔，追蹤碼寫入中繼資料 |
| 可轉頁面的 Office（`.doc .docx .odt .rtf .xls .xlsx .ods .ppt .pptx .odp`） | `pdf_pages`；收件人拿到加上浮水印的 **PDF**（`<檔名>.pdf`） | `.docx .xlsx .pptx`：`ooxml_meta`；`.odt .ods .odp`：`odf_meta`；`.doc .xls .ppt .rtf`：`none` |
| JPEG／PNG 圖片 | `image_visible`：可見加不可見浮水印，格式不變 | `image_invisible`：只加不可見浮水印，格式不變 |
| 其他（GIF、WebP、TIFF、BMP、影片、壓縮檔…） | `none` | `none` |

`none` 只記錄下載者與檔案指紋（SHA-256）；同一收件人重複下載同一檔案只會有一筆紀錄，並支援 Range 請求。有標記的下載以串流送出，不支援 Range。

加標記的圖片會重新編碼並轉正（套用 JPEG 的 EXIF 方向），但不保留 EXIF 與 ICC 色彩設定檔，廣色域照片的顏色可能略有偏差。`pdf_meta` 與圖片的標記副本在記憶體中產生，同時最多兩份；其餘下載會等候空檔。

標記方式在下載開始前就決定：若檔案無法照表中方式標記，會退回較弱的方式（`pdf_pages` → `pdf_meta` → `none`，圖片 → `none`），例如預覽轉檔失敗、檔案損毀或超過上限。有標記的下載一旦開始傳送就不會再退回：`pdf_pages` 下載途中若有頁面失敗，該次下載會中斷，由收件人重新下載。預覽還在轉檔時，下載會回 409，絕不以未標記的原檔取代；介面會請收件人稍後再試。建立分享時，對話框會提醒你哪些檔案會被退回。

| 環境變數 | 預設值 | 說明 |
|---|---|---|
| `SX_MARK_MAX_BYTES` | `268435456`（256 MiB） | 伺服器在記憶體中加標記（`pdf_meta`、圖片）的檔案大小上限，也是溯源頁分析可疑檔案的大小上限。必須為正數。 |
| `SX_MARK_MAX_PIXELS` | `50000000` | 可加標記的圖片像素上限（寬 × 高）。必須為正數。 |
| `SX_UNMARKABLE_POLICY` | `warn` | `warn`：照退回結果送出；`block`：拒絕下載（403 `unmarkable`），並拒絕建立包含這類檔案、允許下載且開浮水印的分享（422）。只對浮水印開啟的分享生效。 |

**追查外流。** 管理員開啟「溯源查詢」（`/admin/trace`），可輸入追蹤碼、SHA-256，或上傳可疑檔案（只在記憶體中分析，不會儲存）。系統會讀取中繼資料、文字層與不可見浮水印，列出下載者、檔案、分享、IP 與時間；查不到時顯示「無法判定」。截圖或螢幕翻拍不帶任何內嵌標記，請從可見浮水印上讀出追蹤碼，再人工輸入查詢。

## 上傳請求

上傳請求讓你向沒有帳號的人收取檔案：寄出一個連結，對方以一次性驗證碼證明 Email，就能直接把檔案上傳到你的檔案清單。

**建立連結。** 開啟「上傳請求」（`/requests`），填寫表單後按「建立請求」：

- **上傳者**：最多 50 個 Email（以逗號或換行分隔），只有這些人能登入此連結。
- **有效期限至**：當天結束為止，最長為從現在起 `SX_SHARE_MAX_DAYS` 天。
- **檔案數上限**與**總容量上限（GB）**：整個請求的限制，所有上傳者共用。
- **允許的副檔名**：選填，例如 `pdf, docx`；留空表示不限類型。
- **附言**：選填，會顯示給上傳者。

詳細頁面會顯示連結（請自行複製並寄給上傳者）、上傳者，以及每個已上傳檔案與其掃描狀態。「撤銷請求」會立即讓連結失效；已上傳的檔案仍保留在你的檔案清單。

**上傳者看到的畫面。** 連結（`/r/<權杖>`）會先要求輸入 Email，寄出 6 位數驗證碼後，顯示限制（允許的類型、剩餘檔案數、剩餘容量）與可續傳的上傳器。每位上傳者只看得到自己的檔案。違反限制的檔案在開始上傳前就會被拒絕，伺服器端也會再檢查一次。

**掃描狀態。** 來自上傳請求的檔案會由 ClamAV 檢查（見下節），並在詳細頁面與「我的檔案」顯示標籤：

| 標籤 | 對你的意義 |
|---|---|
| 掃描中（`pending`） | 等待掃描。無法下載、預覽或分享；頁面會自動更新。 |
| 未發現病毒 | 已掃描，未發現問題，與一般檔案相同。 |
| 已感染 | 符合病毒特徵碼（會顯示名稱）。已隔離：無法下載、預覽或分享。 |
| 未掃描（`skipped`） | 超過 `SX_SCAN_MAX_BYTES`，未經掃描直接放行，請審慎處理。 |
| 掃描失敗（`error`） | 嘗試 5 次仍無法掃描。與感染檔案一樣被封鎖。 |

你自己上傳的檔案不會掃描，也不顯示標籤。

## 廠商帳號

廠商帳號供你經常往來的外部人員使用。與一次性分享的收件人不同，廠商有密碼並強制使用雙因素驗證（TOTP），並在「與我分享」清單中看到分享給他們的檔案。

**建立廠商。** 開啟 **廠商**（`/vendors`），填入電子郵件、顯示名稱、選填的組織與到期日，按 **建立並邀請**。誰能建立廠商由 `SX_VENDOR_CREATION` 決定：

| 值 | 意義 |
|---|---|
| `staff` | 任何員工可直接建立啟用的廠商帳號。 |
| `approval`（預設） | 員工提出申請，由管理員在同一頁面核准或駁回。 |
| `admin` | 只有管理員能建立廠商帳號。 |

**邀請。** 廠商會收到含連結的郵件（`/invite/<token>`，7 天內有效，僅能使用一次）。在該頁面以驗證器 App 掃描 QR code、設定密碼（至少 12 個字元）並輸入 6 位數驗證碼。較新的邀請（**重新邀請**）會取代舊連結。帳號可停用（其所有登入階段立即結束），並於所選日期到期。

**分享。** 在分享對話框中，除了電子郵件收件人，也可選擇廠商。任何員工都能分享給任何啟用中的廠商。廠商不需電子郵件驗證碼；檢視模式、浮水印、期限、檢視次數與 IP 規則與一次性分享相同，浮水印顯示廠商的電子郵件。

**廠商看到什麼。** 登入後進入 **與我分享**（`/vendor/shares`）：列出每個分享的分享者、附言、期限與檔案，可檢視與下載。**上傳**（`/vendor/upload`）讓他們傳檔給曾分享給他們或建立其帳號的員工；他們看不到完整的員工名單。廠商上傳的檔案與上傳請求一樣會經 ClamAV 掃描，並以廠商名稱顯示在員工的 **我的檔案** 中。

## ClamAV 病毒掃描

外部使用者透過上傳請求連結上傳的檔案，以及廠商直接上傳的檔案，在收件的員工能下載之前會先由 ClamAV 掃描。`clamav` 服務隨整組服務啟動，worker 將每個檔案（僅在記憶體中解密，不寫入磁碟）送給它。

- 首次啟動會下載病毒碼，需要數分鐘。期間上傳的檔案維持 `pending`，clamd 就緒後才會掃描。
- 感染的檔案會被隔離而無法下載，並寄信通知請求者與所有管理員。連續 5 次無法掃描的檔案會被封鎖，並通知請求者。
- 超過 `SX_SCAN_MAX_BYTES`（預設 1 GiB；ClamAV 本身的硬上限約 4000 MiB）的檔案會**不經掃描**直接放行，並顯示警告徽章、在寄給請求者的信中附上警告。這是對「每個外部上傳都會掃描」的已接受例外；日後會隨管理員規則提供改為封鎖的選項。
- 要調高上限，請同時把下列項目調到不小於新值：`SX_SCAN_MAX_BYTES`、`clamd.conf` 的 `StreamMaxLength` 與 `MaxFileSize`，以及 `docker-compose.yml` 中 `clamav` 的 `/tmp` tmpfs 大小（clamd 在那裡暫存串流，位於記憶體）。
- ClamAV 的掃描時間、大小與壓縮檔限制會提前結束掃描，且仍回報 OK（`AlertExceedsMax` 為 `no`），所以「未發現病毒」的意思是在 ClamAV 的限制內未發現病毒，不代表檔案已被證明安全。
- clamd 約需 1.5 至 3 GB 記憶體（`mem_limit: 4g`）。worker 沒有對外網路；`clamav` 位於自己的 `updates` 網路，該網路可連外以更新病毒碼。（`app` 與 `caddy` 位於 `sx` 網路，該網路同樣可連外。）

## 備份

下列各項必須一起備份：

1. 資料庫：`docker compose exec -T postgres pg_dump -U sx sx > sx.sql`
2. `sxdata` volume（加密後的檔案與暫存），或你的 S3 bucket：
   `docker run --rm --volumes-from "$(docker compose ps -aq app)" -v "$PWD:/backup" debian:bookworm-slim tar -C /data -czf /backup/sxdata.tgz .`
3. **`.env` 檔。其中的 `SX_MASTER_KEYS` 存放主金鑰。主金鑰遺失，已儲存的檔案即無法解密。請在伺服器之外另存一份。**

## 還原

還原時必須使用與備份當時**相同的 `SX_MASTER_KEYS` 與 `SX_ACTIVE_KEY_ID`**，否則還原後的檔案無法解密。

1. 把備份的 `.env` 放回 `docker-compose.yml` 旁。
2. 建立容器與空的 volume，只啟動 PostgreSQL，再把備份匯入空的資料庫：
   ```sh
   docker compose create
   docker compose up -d postgres
   # 備份檔內有這個帳號的授權；app 啟動時會補上密碼與權限
   docker compose exec -T postgres psql -U sx -d sx -c 'CREATE ROLE sx_worker'
   docker compose exec -T postgres psql -U sx -d sx -v ON_ERROR_STOP=1 < sx.sql
   ```
3. 還原 `sxdata` volume（或你的 S3 bucket）：
   `docker run --rm --volumes-from "$(docker compose ps -aq app)" -v "$PWD:/backup" debian:bookworm-slim tar -C /data --exclude=./staging/audit-anchor.json -xzf /backup/sxdata.tgz`
4. 選用：以同樣方式（把 `app` 換成 `caddy`）還原 `caddydata` volume 以保留 TLS 憑證；否則 Caddy 會重新申請。
5. `docker compose up -d`。

## 主金鑰輪替

1. 產生新金鑰：`openssl rand -base64 32`。
2. 把新金鑰加到 `SX_MASTER_KEYS`，與舊金鑰並列（`1:<舊>,2:<新>`），並設 `SX_ACTIVE_KEY_ID=2`。
3. 在進行下一步**之前**，先把**所有** app 與 worker 實例重啟到新的使用中金鑰（`docker compose up -d`），避免仍有實例以舊金鑰寫入。
4. 執行 `docker compose exec app /secure-exchange rotate-keys`。此命令會載入完整設定（資料庫、金鑰、SMTP 等），因此請在已有 `.env` 設定的 app 容器內執行，而不是在主機上。重複執行，直到回報 `rotated 0 values`。
5. 這時才從 `SX_MASTER_KEYS` 移除舊金鑰並重啟。確認下載仍正常之前，請保留舊金鑰備份。

## 開發環境

```sh
docker compose -f docker-compose.dev.yml up -d     # postgres :55432、minio :59000、mailpit :51025（介面 :58025）
export SX_TEST_DATABASE_URL='postgres://sx:sx@localhost:55432/sx?sslmode=disable'
export SX_TEST_S3_ENDPOINT=localhost:59000          # 選用；未設定時 S3 測試會跳過
(cd web && npm ci && npm run build)                 # Go 執行檔會內嵌 internal/webui/dist
go vet ./... && go test ./...
docker run --rm -v "$PWD:/app" -w /app golangci/golangci-lint:v2.15.0 golangci-lint run --build-tags tools ./...
```

未設定 `SX_TEST_DATABASE_URL` 時，資料庫測試會跳過。CI 以 `-race` 執行全部測試；Go（合併 tools 測試）或前端的語句覆蓋率低於 90% 時 CI 會失敗（`scripts/covergate.sh`、vitest thresholds）。

`//go:build tools` 測試（LibreOffice、poppler、FFmpeg）在 worker-test 映像中執行；它加入開發用 compose 網路，以服務名稱連到 PostgreSQL 與 MinIO（原始碼掛載於 `/src`）：

```sh
docker compose -f docker-compose.dev.yml --profile tools run --rm worker-test
```

CI 以獨立的 `tools` job 執行這些測試。

### 端對端測試（瀏覽器）

`e2e/` 是 Playwright（僅 Chromium）瀏覽器測試。`scripts/e2e.sh` 會（套用 `docker-compose.build.yml`）從原始碼建置並啟動一套用完即丟的 compose 環境（專案名稱 `sxe2e`，HTTPS `:59443`、mailpit `:59025`、OIDC 測試用的 Dex `:59556`），等待服務就緒後執行測試，結束時（含失敗與 Ctrl-C）刪除環境、資料卷與暫時的 `.env`：

```sh
(cd e2e && npm ci && npx playwright install chromium)   # 第一次；Linux 改用 npx playwright install --with-deps chromium
scripts/e2e.sh                                          # 全部；參數會傳給 playwright，例如 tests/auth.spec.ts
E2E_KEEP=1 scripts/e2e.sh tests/auth.spec.ts            # 結束後保留環境以便除錯
scripts/e2e.sh tests/admin.spec.ts --no-deps               # 只跑 admin（不加 --no-deps 會連 chromium 專案一起跑完）
```

需要 Docker、Node.js 與 `openssl`；已有 `.env` 時拒絕執行。ClamAV 病毒碼存在 `.e2e-clamav/`，第一次執行需下載數百 MB；在 Linux 上該目錄會被 ClamAV 容器 chown 成 uid 100，要刪除需用 sudo。失敗時的 trace 用 `cd e2e && npx playwright show-report`（或 `npx playwright show-trace test-results/<測試>/trace.zip`）開啟；所有服務的日誌在 `e2e/test-results/compose.log`。測試環境的 Caddy 會信任測試送出的 `X-Forwarded-For`，讓每個測試有自己的限流額度（僅限 e2e）。OIDC 登入以 Dex（`https://dex.localhost:59556/dex`，自簽憑證放在暫時的 `.e2e-dex/`）測試。LDAP 沒有端對端測試（由 Go 測試以 stub 涵蓋）。 CI 由 `.github/workflows/e2e.yml` 在每個非文件變更的 PR 與 main push 執行（尚非必要檢查），失敗時上傳 `playwright-report` 與 `test-results`（含 `compose.log`）為 artifact，保留 7 天。

## 安全性

請以私下方式回報弱點，詳見 [SECURITY.md](SECURITY.md)。

## 授權

[AGPL-3.0](LICENSE)
