# 表單功能設計（issue #55）

日期：2026-12-10。狀態：已實作（#65），隨 v1.1.0 發布。
上位文件：[2026-10-24-secure-exchange-design.md](2026-10-24-secure-exchange-design.md)（§3、§5.3、§5.7、§5.8、§5.9、§6）與 [2026-11-07-phase7-admin-design.md](2026-11-07-phase7-admin-design.md)（§3 強制規則）。本文件只寫表單功能新增的決定；與上位文件衝突時以本文件為準。

## 1. 目的與使用情境

issue #55：「新增表單功能，對外調查的表單彙整直接進入系統內。特別注意：表單有可能被注入惡意指令。」

- 員工建立表單、設定欄位，把連結發給外部對象填寫；回覆集中存在系統內，不經 Email、不經第三方表單服務。
- **填表對象兩種都支援**（使用者決定）：
  - **指定名單**：沿用上傳請求的 email 名單＋驗證碼（§5.3），知道是誰填的。
  - **公開連結**：任何拿到連結的人都能填，不驗證身分。
- **欄位**：基本欄位＋附件上傳（使用者決定）。
- **彙整**：員工在系統內看每份回覆與統計，可匯出 CSV（使用者決定）。

## 2. 目標、非目標、反目標

**目標**
1. 員工可建立、編輯（有回覆前）、關閉、刪除表單。
2. 兩種填表模式：指定名單（驗證碼）與公開連結。
3. 欄位類型：單行文字、多行文字、單選、複選、數字、日期、Email、附件。
4. 附件走既有的加密儲存、tus 可續傳上傳與 ClamAV 掃毒。
5. 結果頁：回覆清單、單份回覆、每題統計；CSV 匯出。
6. 管理員強制規則可限制公開表單與公開表單的附件。
7. 全程稽核。

**非目標**
- 不做條件邏輯（依答案跳題）、分頁表單、計分測驗。
- 不做填表後修改回覆。指定名單每人限一份；要修改就請員工刪掉那份讓對方重填。
- 不做表單範本市集、不做外部 webhook。
- 不寄回條給填表人（見 §6.6）。
- 不做 CAPTCHA（不能加新的相依套件，也不想把填表人的資料送去第三方）。公開表單靠速率限制與回覆上限防濫用。

**反目標**（技術上能跑也算失敗）
- 回覆內容在任何地方被當成程式碼、HTML、SQL、公式或指令執行（見 §6）。
- 填表人能送出表單定義以外的欄位、選項以外的值，或繞過長度、數量、大小上限（只擋前端不算）。
- 公開表單能被用來把系統當成垃圾信中繼站，或塞爆儲存空間。
- 未通過掃毒的附件能被下載或預覽。
- 員工能看到別人的表單回覆（管理員除外，且要寫稽核，同上位文件 §6）。

## 3. 資料模型

新增 migration `0011_forms.sql`。

```sql
CREATE TABLE forms (
  id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES users,
  token_hash bytea NOT NULL UNIQUE, token_sealed bytea NOT NULL,
  title text NOT NULL, description text NOT NULL DEFAULT '',
  mode text NOT NULL CHECK (mode IN ('listed','public')),
  fields jsonb NOT NULL,                 -- 欄位定義，見 §4；有回覆後鎖定
  expires_at timestamptz NOT NULL,
  max_responses int NOT NULL CHECK (max_responses > 0),
  notify text NOT NULL DEFAULT 'each' CHECK (notify IN ('each','daily','off')),
  closed_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE form_respondents (  -- 只有 listed 模式有資料
  id uuid PRIMARY KEY, form_id uuid NOT NULL REFERENCES forms ON DELETE CASCADE,
  email text NOT NULL, first_opened_at timestamptz, submitted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX form_respondents_email ON form_respondents (form_id, lower(email));
CREATE TABLE form_otps     (...同 request_otps，respondent_id...);
CREATE TABLE form_sessions (...同 request_sessions；respondent_id 可為 NULL（public）, form_id NOT NULL...);
CREATE TABLE form_responses (
  id uuid PRIMARY KEY, form_id uuid NOT NULL REFERENCES forms ON DELETE CASCADE,
  respondent_id uuid REFERENCES form_respondents ON DELETE SET NULL,
  status text NOT NULL CHECK (status IN ('draft','submitted')),
  answers_sealed bytea,                  -- 加密的答案 JSON，見 §6.3
  ip text NOT NULL, user_agent text NOT NULL,
  submitted_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX form_responses_one_per_respondent ON form_responses (respondent_id) WHERE status = 'submitted';
ALTER TABLE uploads ADD COLUMN form_response_id uuid REFERENCES form_responses ON DELETE CASCADE, ADD COLUMN form_field text;
ALTER TABLE files   ADD COLUMN form_response_id uuid REFERENCES form_responses ON DELETE CASCADE, ADD COLUMN form_field text;
ALTER TABLE site_rules ADD COLUMN forms_public text NOT NULL DEFAULT 'no_files'
  CHECK (forms_public IN ('off','no_files','on')),
  ADD COLUMN forms_max_responses int NOT NULL DEFAULT 1000;
```

- `forms.token_sealed` 與 `form_responses.answers_sealed` 加進 `sxcrypto.sealedCols`，`rotate-keys` 一併換金鑰。
- **草稿回覆**：填表人第一次上傳附件時建立 `status='draft'` 的回覆，附件掛在它底下；送出時才寫入答案並改成 `submitted`。超過 24 小時沒送出的草稿與其附件由既有的每小時清理工作刪除。
- 附件是 `files` 的一列，擁有者是表單擁有者，`scan_status='pending'`，走既有的掃毒與下載閘門。附件不出現在員工的「我的檔案」清單（以 `form_response_id IS NOT NULL` 排除），只在表單結果頁出現；員工可以從結果頁把附件「存到我的檔案」（之後就能分享）。

## 4. 欄位定義

`forms.fields` 是陣列，每個元素：

```json
{"id":"f_3k9x", "type":"single_choice", "label":"...", "help":"...", "required":true,
 "options":["A","B"], "max_len":500, "min":0, "max":100,
 "max_files":3, "max_bytes":104857600, "exts":["pdf","docx"]}
```

| 類型 | 驗證 |
|---|---|
| `short_text` | 字串，`max_len` ≤ 500（預設 200），不可含換行 |
| `long_text` | 字串，`max_len` ≤ 10000（預設 2000） |
| `single_choice` | 必須完全等於某個選項 |
| `multi_choice` | 選項子集，不可重複 |
| `number` | 十進位數字字串，可設 `min`／`max`，最多 15 位有效數字；存成字串，不做浮點運算 |
| `date` | `YYYY-MM-DD`，必須是有效日期 |
| `email` | 同既有 `normEmails` 的規則；**只當資料存，系統絕不寄信到這個地址**（§6.6） |
| `file` | 上傳到該欄位的附件 id 清單；`max_files` ≤ 10，`max_bytes` 與 `exts` 不能比規則 7（外部上傳）寬 |

定義本身的上限：最多 50 個欄位；`label` ≤ 200 字、`help` ≤ 1000 字；每題最多 50 個選項、每個選項 ≤ 200 字；`id` 由伺服器產生（`f_` + 隨機），員工不能指定。

**有回覆後鎖定欄位**：已有任何 `submitted` 回覆時，只能改標題、說明、期限、回覆上限、通知方式與關閉；不能新增、刪除、修改欄位（否則舊回覆與欄位對不上）。要改欄位就複製成新表單。

## 5. 流程

### 5.1 員工

- 「表單」頁：清單（標題、模式、回覆數、期限、狀態）、建立、複製、關閉、刪除。
- 建立／編輯：標題、說明、模式（公開模式受規則 `forms_public` 限制，被禁時顯示灰色並標示「由管理員設定」）、名單（listed）、期限、回覆上限（不可超過 `forms_max_responses`）、通知方式、欄位編輯器（新增、排序、刪除、設定）。
- 結果頁：回覆清單（時間、填表人 email 或「公開」、附件掃毒狀態）、單份回覆、每題統計（選擇題計數；數字題最小／最大／平均；文字題只列回覆數）、匯出 CSV、刪除單份回覆。
- 刪除表單：連同回覆與附件一起刪（附件依既有刪檔流程）。

### 5.2 填表人

- **listed**：連結 → 輸入 email → 收驗證碼 → 填表。完全沿用 `internal/intake/access.go` 的流程：名單外的 email 得到一樣的回應、6 位數驗證碼、10 分鐘、單次使用、5 次嘗試、依 email 與 IP 限速。已送出過的人再進來只看到「已填寫」。
- **public**：連結 → 直接填表。第一次開啟時發一個綁定此表單的短效 session cookie（HttpOnly、Secure、SameSite=Strict），附件上傳與送出都要有這個 session。
- 附件：tus 掛在 `/api/f/{token}/uploads/`，同上傳請求（`/api/r/{token}/uploads/`）的做法。
- 送出：伺服器驗證（§6.1）→ 加密存檔 → 回覆「已收到」。頁面不回顯填表人輸入的內容。

### 5.3 強制規則（擴充 phase7 §3.1）

| # | 規則 | 值 |
|---|---|---|
| 10 | 公開表單 | 不允許 / 允許但不能有附件欄位（預設）/ 允許 |
| 11 | 表單回覆上限 | 單一表單最多幾份回覆（預設 1000） |

既有規則套用到表單：規則 6（外部 IP 限制）套用到所有填表人；規則 7（外部上傳副檔名、大小）套用到附件；規則 8（儲存配額）把附件算進表單擁有者的用量；規則 9（保留期限）在表單過期或關閉後起算，到期刪除回覆與附件。規則收緊時同 phase7 §3.2：既有公開表單變成不允許時，連結立即失效；附件欄位不再允許時，附件欄位停止接收上傳。

### 5.4 通知與稽核

- 通知擁有者：`each` 每份回覆寄一封（只寫表單名稱、時間與結果頁連結，**不含答案內容**）；`daily` 每天彙整一封；`off` 不寄。公開表單預設 `daily`。附件掃到病毒時同既有流程通知擁有者與管理員。
- 稽核事件：`form.create`、`form.update`、`form.close`、`form.delete`、`form.code_sent`、`form.verify`（成功／失敗）、`form.submit`、`form.response_view`、`form.response_delete`、`form.export`、管理員開啟他人表單。稽核只記 id 與結果，**不記答案內容**。

## 6. 防注入（issue #55「表單可能被注入惡意指令」）

原則：**回覆一律是不可信任的資料**，在每個出口都依那個出口的語法處理，而不是在入口「過濾掉危險字」。

### 6.1 入口：嚴格驗證

- 只接受 `Content-Type: application/json`，請求本體上限 256 KiB。
- 答案物件的 key 必須是表單的欄位 id；多出來的 key、缺少的必填欄位、型別不符、選項以外的值、超過長度一律拒絕（400），整份不存。
- 文字正規化：轉成 NFC；拒絕 NUL 與 C0／C1 控制字元（`long_text` 允許 `\n` 與 `\t`，`\r\n` 轉 `\n`）；**拒絕 Unicode 雙向控制字元**（U+202A–202E、U+2066–2069），避免顯示時文字順序被偽造（Trojan Source 類攻擊）。
- 附件 id 必須屬於這份草稿回覆、這個欄位，而且已上傳完成。
- 驗證邏輯放在 Go 的 `internal/forms`，前端驗證只是提示。

### 6.2 SQL

全部用 pgx 參數綁定；答案整包加密後存成 `bytea`，不會出現在任何 SQL 字串裡。統計（§5.1）在 Go 裡解密後計算，不用 SQL 的 JSON 運算子處理答案。

### 6.3 儲存

答案 JSON 以主金鑰包裝的 AES-256-GCM 加密（`Seal`，aad = `form_answers:` + response id），跟 TOTP 密鑰、郵件內容同一套機制。資料庫外洩時看不到調查內容。

### 6.4 網頁顯示（XSS）

- 回覆只以 React 的文字節點顯示；**禁止 `dangerouslySetInnerHTML`**，加一條 lint／測試規則確認 `web/src/pages/forms` 底下沒有用到。
- 不自動把網址轉成連結；`email` 欄位也不做 `mailto:`。
- 表單標題、說明、欄位標籤是員工輸入的，填表頁同樣只當純文字顯示（員工帳號被盜時也不能拿表單打外部的人）。
- 沿用既有 CSP（禁止 inline script）。

### 6.5 CSV 匯出（公式注入）

- 每個儲存格以 `=`、`+`、`-`、`@`、Tab（`\t`）、CR（`\r`）、全形 `＝`、`＋`、`－`、`＠` 開頭時，前面加上 `'`。
- 依 RFC 4180 加引號與跳脫；檔頭加 UTF-8 BOM 讓 Excel 正確顯示中文。
- 檔名由伺服器產生（`form-<id>-<日期>.csv`），不用表單標題（避免標頭注入）。
- 附件欄位匯出成檔名清單，不含連結。

### 6.6 Email

- 系統**不寄信給填表人填的任何地址**，所以公開表單不能被拿來當垃圾信中繼站。listed 模式只寄驗證碼到名單上的地址（員工設定的，不是填表人輸入的）。
- 通知信不含答案內容（§5.4），填表人無法透過表單把釣魚內容送進員工信箱。
- 主旨與內文中的表單標題移除 CR／LF。

### 6.7 稽核與 syslog

稽核不記答案。會進稽核的填表人資料（email、User-Agent）由 `syslogfwd` 以 `json.Marshal` 編碼後送出，CR／LF 會被跳脫成 `\r`／`\n`，無法偽造新的 syslog 行；加一個含 CR／LF 的 User-Agent 測試把這點固定下來。

### 6.8 附件

ClamAV 掃毒、副檔名白名單（表單欄位設定與規則 7 取交集）、加密儲存；下載一律 `Content-Disposition: attachment` 與 `X-Content-Type-Options: nosniff`；線上預覽走既有的隔離 worker 容器。未掃完或有病毒的檔案不能下載或預覽。

### 6.9 AI／自動化處理

系統本身不把回覆送進任何 LLM。若日後要加「AI 摘要回覆」之類的功能，回覆必須當作不可信任的資料處理（不可當指令、不可觸發工具呼叫），另寫設計。

## 7. 防濫用（公開表單）

- 開啟表單、上傳、送出依 IP 限速（送出：每 IP 每表單每小時 10 份）。
- 每份表單的回覆上限（`max_responses`，且不超過規則 11）；到上限自動停止接收。
- 草稿與未完成上傳 24 小時後清掉；附件計入擁有者配額，配額滿就拒絕上傳。
- 隱藏的誘餌欄位（honeypot）：有填就回「已收到」但不存。

## 8. API（草案）

員工（需登入、CSRF）：
`GET/POST /api/forms`、`GET/PATCH/DELETE /api/forms/{id}`、`POST /api/forms/{id}/close`、`POST /api/forms/{id}/copy`、
`GET /api/forms/{id}/responses`、`GET/DELETE /api/forms/{id}/responses/{rid}`、`GET /api/forms/{id}/summary`、`GET /api/forms/{id}/export.csv`、
`POST /api/forms/{id}/responses/{rid}/files/{fid}/save`（存到我的檔案）。
管理員：`GET /api/admin/forms`、`GET /api/admin/forms/{id}` 與結果頁（每次開啟寫稽核）。

填表人：
`GET /api/f/{token}`（表單定義）、`POST /api/f/{token}/code`、`POST /api/f/{token}/verify`、`POST /api/f/{token}/session`（public）、
`/api/f/{token}/uploads/`（tus）、`DELETE /api/f/{token}/files/{fid}`、`POST /api/f/{token}/submit`。

## 9. 測試重點

1. 多出來的欄位、錯型別、選項外的值、超長、控制字元、雙向控制字元、超大本體 → 400，且資料庫沒有任何新增。
2. CSV 匯出：每一種公式開頭字元（含全形）都被加上 `'`；含逗號、引號、換行的值正確跳脫；用 Go 的 `encoding/csv` 讀回後內容一致。
3. 前端：含 `<script>`、`<img onerror>`、`javascript:` 的回覆顯示成純文字；`web/src/pages/forms` 沒有 `dangerouslySetInnerHTML`。
4. 兩個 session 同時送出，最後一份剛好卡在 `max_responses`：只有一份成功（`forms` 列 `FOR UPDATE`）。
5. listed 模式同一人重複送出只成功一次。
6. 表單關閉、過期、被撤銷或規則改成禁止公開後，上傳到一半與送出都被拒（410），頁面顯示原因。
7. 附件：掃毒前不能下載；病毒檔被隔離並通知；附件 id 不能跨回覆、跨欄位、跨表單使用。
8. 有回覆後修改欄位 → 409。
9. 通知信與稽核紀錄不含答案內容。
10. `rotate-keys` 會換掉 `form_responses.answers_sealed` 與 `forms.token_sealed`。

## 10. 實作順序（之後拆成實作計畫）

1. Migration、`internal/forms` 服務（表單 CRUD、欄位定義驗證）、規則 10／11。
2. 填表人存取：listed 驗證碼、public session、答案驗證、加密儲存、送出。
3. 附件：tus 掛載、草稿回覆、掃毒、清理。
4. 結果：回覆清單、統計、CSV 匯出、通知、稽核、管理員瀏覽。
5. 前端：表單清單、編輯器、結果頁、填表頁、i18n（中英）。
6. e2e、使用者手冊與管理員手冊。

## 11. 留給實作者決定

- 欄位編輯器的排序互動（拖拉或上下按鈕；不能加新的 npm 相依套件）。
- 每日彙整通知寄出的時間點。
- 統計頁的圖表呈現方式（不加圖表套件，以表格與長條呈現）。
