# RLSentry

**用攻擊者的角度，實際測試你的 Supabase 權限設定有沒有漏。**

RLSentry 會用「未登入的路人」、「User A」、「User B」三種身分，對 Supabase 專案的每張資料表、每個 view、每個函式實際發出讀寫請求，再跟你宣告的「應該要有的權限」比對。兩者對不上的地方就是漏洞。每個漏洞都附上證據、一行重現指令和修補 SQL。

```bash
rlsentry scan https://your-app.example --profile audit --allow-host your-app.example   # 只給網址，強制唯讀
rlsentry scan --profile dev --api-url http://127.0.0.1:54321 --env-file .env            # 本機完整測試（含增刪改）
rlsentry scan --profile ci  --api-url ... --baseline .rlsentry-baseline.json           # PR 開出新漏洞就擋下
```

範例報告：[`docs/sample-report/`](docs/sample-report/)（下載 `report.html` 後用瀏覽器打開）。

---

## 目錄

1. [為什麼需要它](#為什麼需要它)
2. [功能總覽](#功能總覽)
3. [安裝](#安裝)
4. [快速開始（本機靶場）](#快速開始本機靶場)
5. [三種模式](#三種模式)
6. [指令與參數](#指令與參數)
7. [環境變數](#環境變數)
8. [Expected policy：告訴它「應該」怎樣](#expected-policy告訴它應該怎樣)
9. [21 項檢查](#21-項檢查)
10. [輸出與報告怎麼讀](#輸出與報告怎麼讀)
11. [放進 CI：baseline 與 GitHub Action](#放進-cibaseline-與-github-action)
12. [Make 指令](#make-指令)
13. [架構](#架構)
14. [成果](#成果)
15. [RLSentry 本身的安全設計](#rlsentry-本身的安全設計)
16. [已知限制](#已知限制)
17. [倫理](#倫理)
18. [專案結構](#專案結構)

---

## 為什麼需要它

Supabase（和 Firebase 一樣）讓瀏覽器直接連資料庫，**Row-Level Security（RLS）是唯一一道門**。門的鑰匙（anon key）本來就公開在每個前端裡，所以 RLS 只要寫錯一行，資料就等於公開。AI 建站工具（Lovable、Bolt、v0 等）大量以 Supabase 當預設後端，產生網站的人往往不知道 RLS 是什麼。

- **[UpGuard，2026-09](https://www.upguard.com/blog/everything-everywhere-systemic-data-exposure-in-supabase-apps)**：在約 30 萬個使用 Supabase 的網域中，找到 16,326 個資料庫的表可被任何人讀取，其中 55.8% 有個資跡象。
- **[VibeLocked，2026-10](https://buttondown.com/vibelocked/archive/vibelocked-edition-2-one-in-five-supabase-apps/)**：603 個用 Supabase 的 AI 生成 app 中，120 個（19.9%）只用公開金鑰就回傳真實資料。
- **CVE-2025-48757**：Lovable 產生的網站因 RLS 不足，未登入就能讀寫資料表。
- 現有工具只檢查「設定存不存在」：Supabase Security Advisor（splinter）**刻意不檢查** `SELECT ... USING (true)`，因為它分不出「刻意公開」和「不小心公開」。這種錯 RLSentry 能抓到，因為你會告訴它哪些東西該公開。

### 跟現有工具的差別

| | Supabase Security Advisor（splinter） | gitleaks／TruffleHog | 通用 DAST（ZAP、Burp） | **RLSentry** |
| --- | --- | --- | --- | --- |
| 做法 | 白箱：看 SQL 設定 | 掃 git 裡的密鑰 | 黑箱：掃網頁漏洞 | **多身分差分測試：真的去試** |
| 需要資料庫權限 | 需要 | 不需要 | 不需要 | audit 模式不需要 |
| 抓得到「policy 有寫但邏輯錯」 | 部分 | 否 | 否（不懂 RLS 與身分） | **是** |
| 分得出刻意公開與意外公開 | 否 | — | 否 | **是（expected policy）** |
| 抓得到部署後才出現在 JS bundle 的 service_role key | 否 | 否（看不到 build 產物） | 否 | **是** |
| 分得出「anon 能呼叫的函式」是否真的能改資料 | 否（只看權限） | — | 否 | **是（rollback 實測）** |
| 測得到增、刪、改 | 否 | — | 有限 | **是（canary 列＋資料庫驗證）** |
| 證明漏洞真的可被利用 | 否 | 否 | 部分 | **是（附重現指令）** |
| 放進 CI 擋 PR | 可（純 lint） | 可 | 困難 | **是（GitHub Action + SARIF）** |

RLSentry 在 dev／ci 模式也會執行 splinter，把每個發現標成 **confirmed**（splinter 也有警告）或 **probe-only**（只有動態測試抓到），並把 splinter 有警告、實測卻無法利用的列成 **lint-only**。

---

## 功能總覽

| 功能 | 說明 | 模式 |
| --- | --- | --- |
| 前端偵察（Recon） | 下載網站與它的 JS chunk，找出 Supabase 網址、anon key、被打包進去的 `service_role`／`sb_secret_` 金鑰、程式碼用到的表與函式 | 全部（有給 `app_url` 時） |
| 自動探索 | 從 PostgREST OpenAPI 列出所有表、view、函式；OpenAPI 被關掉時改用前端程式碼裡找到的名稱 | 全部 |
| 讀取探測 | 路人、A、B 各自問「看得到幾筆」（`HEAD` + `count=exact`，不下載資料），包含 A 看 B 的資料、跨租戶讀取 | 全部 |
| 寫入探測 | 新增、修改、刪除、冒名新增、改主人、改受保護欄位；只對 RLSentry 自己建立的 canary 列，結果到資料庫驗證，結束後清除 | dev、ci |
| 提權鏈 | 修改自己的 `user_metadata` 後是否能讀到別人的資料；把自己加進別的租戶後是否能讀到該租戶資料 | dev、ci |
| 函式探測 | 函式是否把資料給路人或別人；路人呼叫函式是否會改動資料庫（在必定 rollback 的交易中實測） | 讀取：全部；寫入：dev、ci |
| 白箱交叉比對 | 執行內附的 splinter，標出 confirmed／probe-only／lint-only | dev、ci |
| 預期政策 | 用 YAML 宣告每張表、每個動作、每種身分「應該」的權限；沒寫時用保守預設 | 全部 |
| 四種輸出 | HTML 報告、JSON、SARIF（GitHub Security 分頁）、Markdown 摘要 | 全部 |
| CI 閘門 | `--fail-on` 嚴重度門檻、`--baseline` 只擋新漏洞、GitHub Action | ci（`--fail-on` 任何模式都能用） |
| 安全機制 | 授權主機白名單、audit 強制唯讀、限速、金鑰遮罩、報告防注入 | 全部 |

---

## 安裝

需要 Python 3.10 以上。

```bash
# 從 GitHub 安裝成指令 rlsentry
pip install "git+https://github.com/kuanyi0226/2026-Fall-NTU-Cybersec-Final-Project.git"
rlsentry --version

# 或 clone 下來開發（建立 .venv，含測試工具）
git clone https://github.com/kuanyi0226/2026-Fall-NTU-Cybersec-Final-Project.git rlsentry
cd rlsentry
make install
```

要跑本機靶場另外需要 Docker 和 [Supabase CLI](https://supabase.com/docs/guides/cli)。

---

## 快速開始（本機靶場）

靶場是一個跑在你電腦上的 Supabase，裡面有 14 個漏洞情境、每個情境的安全對照版本，以及幾個「看起來可疑但其實安全」的陷阱。

```bash
make lab          # 啟動本機 Supabase、載入情境與假資料、寫出 lab/lab.env、建立 demo 前端
make scan-dev     # 完整掃描（含增刪改），報告在 out/dev/report.html
make bench        # benchmark：準確率、誤報率、寫入安全，結果在 bench/results/RESULTS.md
make test         # 單元測試
```

只給網址的外部稽核（簡報 Demo 用）：

```bash
make demo-serve   # 另開一個終端機：:5173 是把 service_role key 打包進去的前端，:5174 是修好的版本
make scan-audit   # 報告在 out/audit/report.html
```

用完關掉靶場：`make lab-stop`。

靶場的表名開頭代表用途：`v` 是有漏洞的版本，`s` 是同一情境的安全版本，`c` 是陷阱（看起來可疑但其實沒問題）。

---

## 三種模式

| profile | 給誰 | 會做什麼 | 不會做什麼 |
| --- | --- | --- | --- |
| `audit`（預設） | 稽核者、資安顧問、正式網站 | 前端偵察、讀取探測、函式讀取探測 | **任何資料寫入**（程式層在送出前就擋）、連資料庫（就算有設定 `--db-url` 也會忽略） |
| `dev` | 開發者本機、staging | 全部：寫入探測、提權鏈、函式寫入探測、splinter 交叉比對 | 動到真實資料：canary 用完即刪，benchmark 驗證所有表內容前後一致 |
| `ci` | 團隊 CI | 同 dev；預設 `--fail-on high`，有新漏洞就 exit 1 | 因為已知問題擋 PR：用 `--baseline` 只擋新的 |

dev／ci 沒有提供 `--db-url` 時，會略過寫入探測與 splinter，只做讀取探測，並在報告備註中寫明。

---

## 指令與參數

```
rlsentry [--version] scan [app_url] [options]
```

| 參數 | 預設 | 說明 |
| --- | --- | --- |
| `app_url` | 無 | 網站網址。有給才會做前端偵察（找 API 網址、金鑰、外洩的 service_role key）。 |
| `--profile {audit,dev,ci}` | `audit` | 模式，見上表。 |
| `--api-url URL` | 從前端找 | Supabase API 網址，例如 `https://xxxx.supabase.co` 或 `http://127.0.0.1:54321`。沒給 `app_url` 時必填。 |
| `--policy FILE` | 內建保守預設 | 預期政策 YAML，見下一節。 |
| `--db-url URL` | `RLSENTRY_DB_URL` | Postgres 連線字串，只在 dev／ci 使用。建議用環境變數，不要寫在指令列。非本機的主機要加 `--allow-host`。 |
| `--env-file FILE` | 無 | 從檔案讀取 `RLSENTRY_*` 環境變數（`KEY=value` 一行一個，可加引號）。已存在的環境變數不會被覆蓋。 |
| `--allow-host HOST` | 只允許本機 | 確認你有權測試這個非本機主機。可重複使用。沒給就拒絕連線。dev／ci 的資料庫主機也要列出。 |
| `--include REGEX` | 全部 | 只測名稱符合這個正規表示式的表、view、函式。 |
| `--exclude REGEX` | 無 | 略過名稱符合的物件。可與 `--include` 併用。 |
| `--rate N` | 本機 200、遠端 10 | 每秒最多幾個請求。 |
| `--out DIR` | `rlsentry-out` | 輸出資料夾。 |
| `--format LIST` | `html,json,sarif,md` | 要輸出哪些格式，逗號分隔。 |
| `--fail-on SEV` | ci 為 `high`，其他不設 | 有嚴重度 ≥ 這個等級的（新）漏洞就 exit 1。可選 `critical`、`high`、`medium`、`low`、`info`。 |
| `--baseline FILE` | 無 | 之前的 `findings.json`。裡面已有的漏洞不算新的，不會讓 `--fail-on` 失敗。檔案不存在時會警告，並把所有漏洞都當成新的。 |
| `--no-splinter` | 會跑 | dev／ci 不執行 splinter 白箱比對。 |
| `-q`, `--quiet` | 否 | 不在終端機印摘要。 |

### 結束代碼

| 代碼 | 意思 |
| --- | --- |
| `0` | 掃描完成，沒有達到 `--fail-on` 門檻的新漏洞 |
| `1` | 有達到門檻的新漏洞（終端機會列出是哪些） |
| `2` | 無法掃描：找不到 API 網址或金鑰、主機未授權、設定錯誤 |

### 常見用法

```bash
# 1. 只憑網址稽核正式網站（唯讀、不需要帳號）
rlsentry scan https://app.example.com --allow-host app.example.com --allow-host xxxx.supabase.co

# 2. 加上兩個測試帳號，測「A 能不能讀 B 的資料」
export RLSENTRY_USER_A_EMAIL=a@test.example RLSENTRY_USER_A_PASSWORD=...
export RLSENTRY_USER_B_EMAIL=b@test.example RLSENTRY_USER_B_PASSWORD=...
rlsentry scan https://app.example.com --allow-host app.example.com --allow-host xxxx.supabase.co --policy policy.yaml

# 3. 本機或 staging 完整測試（含增刪改與函式）
rlsentry scan --profile dev --api-url http://127.0.0.1:54321 --env-file .env --policy policy.yaml --out out/dev

# 4. 只測某幾張表
rlsentry scan --profile dev --api-url http://127.0.0.1:54321 --env-file .env --include '^(orders|profiles)$'

# 5. CI：只在出現新的 high 以上漏洞時失敗
rlsentry scan --profile ci --api-url http://127.0.0.1:54321 --env-file .env --baseline .rlsentry-baseline.json
```

---

## 環境變數

秘密一律走環境變數（或 `--env-file`），不放在指令列，以免留在 shell 歷史與 CI log。

| 變數 | 用途 |
| --- | --- |
| `RLSENTRY_ANON_KEY` | Supabase 公開的 anon key。有給 `app_url` 時可從前端自動找到。 |
| `RLSENTRY_API_URL` | 只給 `make` 指令與 `lab.env` 用；CLI 本身用 `--api-url`。 |
| `RLSENTRY_DB_URL` | Postgres 連線字串（dev／ci）。 |
| `RLSENTRY_USER_A_EMAIL`、`RLSENTRY_USER_A_PASSWORD` | 測試帳號 A（扮演攻擊者）。 |
| `RLSENTRY_USER_B_EMAIL`、`RLSENTRY_USER_B_PASSWORD` | 測試帳號 B（扮演受害者）。 |

少於兩個測試帳號時，跨使用者的檢查會略過或減少，報告備註會寫明。範本見 [`lab/lab.env.example`](lab/lab.env.example)。

---

## Expected policy：告訴它「應該」怎樣

同一個結果（例如「路人看得到 5 筆」），對商品表是正常、對訂單表是漏洞。所以 RLSentry 需要知道你的意圖。

```yaml
version: 1
schema: public
defaults:                                   # 沒寫的表都用這組
  owner_columns: [user_id, owner_id, created_by, author_id]
  anon:          {select: none, insert: none, update: none, delete: none}
  authenticated: {select: own,  insert: own,  update: own,  delete: own}
rpc_defaults: {anon: none, authenticated: own}

tables:
  products:                                 # 商品目錄本來就公開
    owner_column: null
    anon: {select: all}
    authenticated: {select: all, insert: none, update: none, delete: none}
  profiles:                                 # 主人欄位叫 id；使用者不能自己改 is_admin
    owner_column: id
    protected_columns: [is_admin]
  documents:                                # 登入者都能讀，但只能改自己的
    authenticated: {select: all}
  org_docs:                                 # 多租戶：只能讀自己組織的
    owner_column: null
    authenticated: {select: tenant, insert: none, update: none, delete: none}
    tenant: {column: org_id, membership_table: org_members, user_column: user_id, tenant_column: org_id}

rpc:
  public_stats: {anon: all, authenticated: all}
```

### 權限等級

| 等級 | 意思 |
| --- | --- |
| `none` | 不行 |
| `own` | 只能碰自己的資料（主人欄位 = 自己的 user id） |
| `tenant` | 只能碰同一個團體（公司、群組）的資料 |
| `all` | 全部都可以 |

順序是 `none < own < tenant < all`。實際測到的權限比宣告的寬，就是漏洞。也可以寫 `true`（= `all`）或 `false`（= `none`）。

### 欄位說明

| 鍵 | 說明 |
| --- | --- |
| `schema` | 要測的 schema，預設 `public`。 |
| `defaults.owner_columns` | 自動判斷主人欄位時依序嘗試的欄位名稱。 |
| `defaults.anon`、`defaults.authenticated` | 沒在 `tables` 裡寫的表用這組權限。 |
| `rpc_defaults` | 沒在 `rpc` 裡寫的函式，`anon` 和 `authenticated` 的預設等級。 |
| `tables.<名稱>.owner_column` | 這張表的主人欄位；`null` 表示沒有主人（例如商品表）。 |
| `tables.<名稱>.anon`、`.authenticated` | 覆蓋預設；只需寫要改的動作（`select`、`insert`、`update`、`delete`）。 |
| `tables.<名稱>.protected_columns` | 使用者不能自己修改的欄位，例如 `is_admin`、`role`、`plan`。 |
| `tables.<名稱>.tenant` | 多租戶設定：`column` 是這張表的租戶欄位；`membership_table` 是成員表；成員表裡 `user_column` 是使用者、`tenant_column` 是租戶。 |
| `rpc.<函式名>` | 函式的 `anon`、`authenticated` 等級。 |

### 沒有設定檔時

- 路人：什麼都不行。
- 登入者：只能碰自己的資料。
- 主人欄位的判斷順序：設定檔指定 → `owner_columns` 裡第一個存在的欄位 → （dev／ci）外鍵指向 `auth.users` 的欄位。
- 找不到主人欄位的表：登入者可讀、不可寫。

刻意公開的資料會被列出來，請確認後寫進設定檔。完整範例見 [`lab/expected_policy.yaml`](lab/expected_policy.yaml)。

---

## 21 項檢查

| 規則 ID | 嚴重度 | 檢查什麼 | 模式 |
| --- | --- | --- | --- |
| `KEY-SECRET-IN-BUNDLE` | critical | 前端 JS 裡有 `service_role`／`sb_secret_` 金鑰（等於把整個資料庫交出去） | 有給 `app_url` |
| `RLS-ANON-READ` | high | 路人讀得到資料 | 全部 |
| `RLS-BOLA-READ` | high | A 讀得到別人的資料（OWASP API1:2023 BOLA） | 全部 |
| `RLS-AUTH-READ` | medium | 登入者讀得到不該讀的表 | 全部 |
| `RLS-TENANT-READ` | high | 讀得到別的租戶的資料 | 全部 |
| `RPC-ANON-DATA` | high | 函式把資料回傳給路人 | 全部 |
| `RPC-BOLA` | high | 函式把別人的資料回傳給 A | 全部 |
| `RLS-ANON-INSERT` | critical | 路人能新增 | dev、ci |
| `RLS-ANON-UPDATE` | critical | 路人能修改 | dev、ci |
| `RLS-ANON-DELETE` | critical | 路人能刪除 | dev、ci |
| `RLS-INSERT-SPOOF` | high | A 能用 B 的名義新增資料 | dev、ci |
| `RLS-AUTH-INSERT` | high | 登入者能在不該新增的表新增 | dev、ci |
| `RLS-BOLA-UPDATE` | high | A 能改 B 的資料 | dev、ci |
| `RLS-BOLA-DELETE` | high | A 能刪 B 的資料 | dev、ci |
| `RLS-OWNER-TRANSFER` | medium | A 能把自己的資料主人改成別人 | dev、ci |
| `RLS-AUTH-UPDATE` | medium | 登入者能改共用資料 | dev、ci |
| `RLS-AUTH-DELETE` | medium | 登入者能刪共用資料 | dev、ci |
| `RLS-PRIVESC-COLUMN` | critical | A 能改自己資料的受保護欄位（例如把 `is_admin` 改成 true） | dev、ci |
| `RLS-PRIVESC-METADATA` | critical | A 改自己的 `user_metadata` 後就能讀到別人的資料 | dev、ci |
| `RLS-TENANT-ESCAPE` | critical | A 能把自己加進別的租戶並讀到該租戶的資料 | dev、ci |
| `RPC-ANON-WRITE` | critical | 路人呼叫函式就能改動資料庫（在必定 rollback 的交易中驗證） | dev、ci |

寫入類檢查的做法：先放幾筆屬於 B 的假資料（canary），讓路人和 A 試著去新增、修改、刪除，**直接到資料庫確認有沒有真的被改**，最後刪掉假資料。Supabase 擋下修改和刪除時常常只回「204 成功、改了 0 筆」，只看 API 回應會誤判，所以每筆證據都標有 `verified_by: database`。

---

## 輸出與報告怎麼讀

每次掃描在 `--out` 資料夾產生：

| 檔案 | 給誰 | 內容 |
| --- | --- | --- |
| `report.html` | 人 | 視覺化報告，不需網路即可打開 |
| `findings.json` | 程式 | 完整結果，格式見 [`schema/finding.schema.json`](schema/finding.schema.json)；也可當 `--baseline` |
| `rlsentry.sarif` | GitHub | 上傳到 GitHub Security → Code scanning |
| `summary.md` | PR | 精簡表格，新漏洞標 🆕；GitHub Action 會貼到 job summary |

所有輸出在寫檔前都會遮罩金鑰與 token。

### report.html 的四個區塊

1. **總覽卡片**：critical／high／medium 數量、檢查次數與物件數、**資料寫入請求數**（audit 一定是 0）、splinter 比對結果（confirmed／probe-only／lint-only；audit 不連資料庫，顯示未執行）。
2. **存取矩陣**：一列一個表或函式，一欄一種檢查。
   - `✗` 紅色：違反預期政策（漏洞）
   - `✓` 綠色：正確拒絕
   - `○` 藍色：照設定本來就允許（例如商品表公開）
   - `–` 灰色：略過（例如沒有主人欄位，無法測「別人的」）
   - 空白：這個物件不適用這項檢查
3. **發現**：每個漏洞一張卡片，依嚴重度排序。
4. **lint-only 與備註**：splinter 有警告但實測無法利用的物件，以及掃描過程的注意事項（例如測試帳號不足）。

### 一張漏洞卡片怎麼讀

以範例報告裡的 `RLS-BOLA-READ @ v03_orders` 為例：

| 欄位 | 範例 | 意思 |
| --- | --- | --- |
| 標題與嚴重度 | high · Users can read other users' rows (BOLA) | 什麼問題、多嚴重 |
| 物件、規則、來源 | `v03_orders` · RLS-BOLA-READ · probe-only | 哪張表；來源見下表 |
| 預期 vs 實際 | 預期 `authenticated select: own`；實際 `4 rows visible` | 你說只能看自己的，A 卻看到 4 筆別人的 |
| 重現指令 | `curl -I '.../v03_orders?user_id=neq.<A 的 id>' -H "Authorization: Bearer $USER_A_TOKEN" ...` | 任何人可以照著再打一次確認；金鑰用環境變數代替 |
| 證據 | `{"as": "user_a", "method": "HEAD", "status": 200, "count": 4}` | 用誰的身分、送了什麼、得到什麼 |
| 修補 SQL | `create policy "v03_orders_select_own" ... using ((select auth.uid()) = "user_id")` | 建議的修法，可以直接貼進 migration |

**來源標籤**

| 標籤 | 意思 |
| --- | --- |
| `confirmed` | 動態測試抓到，splinter 也有警告 |
| `probe-only` | 只有動態測試抓到，splinter 沒有任何警告（這是 RLSentry 的附加價值） |
| `probe` | 動態測試抓到；這次沒有跑 splinter（audit 模式） |
| `recon` | 前端偵察發現（例如金鑰外洩） |
| `lint-only` | splinter 有警告，但實測無法利用；列在報告後段，不算漏洞 |

---

## 放進 CI：baseline 與 GitHub Action

### Baseline 流程

1. 在主分支上用 dev 模式掃一次，把結果存成 baseline：`make baseline`（等於把 `findings.json` 複製成 `.rlsentry-baseline.json`），commit 進 repo。
2. 之後每個 PR 用 `--profile ci --baseline .rlsentry-baseline.json` 掃描。
3. 只有 baseline 裡沒有的新漏洞會讓 CI 失敗；修好舊漏洞後重新產生 baseline。

### GitHub Action

本 repo 根目錄的 [`action.yml`](action.yml) 是一個 composite action：

| 輸入 | 預設 | 說明 |
| --- | --- | --- |
| `profile` | `ci` | `audit`／`dev`／`ci` |
| `api-url` | 必填 | Supabase API 網址 |
| `app-url` | 空 | 要做前端偵察的網址 |
| `policy` | 空 | 預期政策 YAML 路徑 |
| `baseline` | 空 | baseline `findings.json` 路徑 |
| `fail-on` | `high` | 失敗門檻 |
| `include` | 空 | 只測符合的物件 |
| `upload-sarif` | `true` | 是否上傳到 GitHub Code scanning |

| 輸出 | 說明 |
| --- | --- |
| `findings` | 漏洞數量 |

Action 會：安裝 RLSentry → 掃描 → 上傳 SARIF → 把整個報告資料夾存成 artifact（`rlsentry-report`）→ 把 `summary.md` 貼到 job summary → 依結束代碼決定成敗。輸入一律透過環境變數傳進 shell，不直接插進指令，避免 script injection。

```yaml
jobs:
  rls:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write}   # 上傳 SARIF 需要
    steps:
      - uses: actions/checkout@v4
      - uses: supabase/setup-cli@v1
      - run: supabase start && supabase db reset
      - uses: kuanyi0226/2026-Fall-NTU-Cybersec-Final-Project@main
        with:
          api-url: http://127.0.0.1:54321
          policy: supabase/expected_policy.yaml
          baseline: .rlsentry-baseline.json
        env:
          RLSENTRY_ANON_KEY: ${{ secrets.SUPABASE_ANON_KEY }}
          RLSENTRY_DB_URL: ${{ secrets.RLSENTRY_DB_URL }}      # 本機 Supabase 的連線字串，見 `supabase status`
          RLSENTRY_USER_A_EMAIL: ${{ secrets.TEST_USER_A_EMAIL }}
          RLSENTRY_USER_A_PASSWORD: ${{ secrets.TEST_USER_A_PASSWORD }}
          RLSENTRY_USER_B_EMAIL: ${{ secrets.TEST_USER_B_EMAIL }}
          RLSENTRY_USER_B_PASSWORD: ${{ secrets.TEST_USER_B_PASSWORD }}
```

本 repo 的 [`lab-e2e`](.github/workflows/lab-e2e.yml) workflow 就是這樣用的：把 [`examples/bad-migration.sql`](examples/bad-migration.sql)（一張 `select using (true)` 的付款表）複製進 migrations，CI 就會因為新的 `RLS-BOLA-READ @ payments` 變紅。這個漏洞 splinter 抓不到。

---

## Make 指令

| 指令 | 做什麼 |
| --- | --- |
| `make help` | 列出所有指令 |
| `make install` | 建立 `.venv` 並安裝 RLSentry 與開發工具（自動找 Python 3.10 以上） |
| `make lab` | 啟動本機 Supabase、載入 14 個情境、寫出 `lab/lab.env`（含隨機產生的測試帳號密碼）、建立 demo 前端 |
| `make lab-stop` | 關閉本機 Supabase |
| `make demo-serve` | 在 :5173（有漏洞）和 :5174（安全）提供 demo 前端 |
| `make scan-audit` | 唯讀外部掃描 demo 前端 → `out/audit/` |
| `make scan-dev` | 完整本機掃描 → `out/dev/` |
| `make scan-ci` | CI 閘門：只對 baseline 以外的新漏洞失敗 → `out/ci/` |
| `make baseline` | 把目前的漏洞存成 CI baseline |
| `make bench` | 在重設過的靶場跑 benchmark → `bench/results/RESULTS.md` |
| `make templates` | 掃描 Supabase 官方範例 app 做外部驗證 → `bench/results/` |
| `make test` | 單元測試（`pytest -m lab` 為端到端測試，需要靶場） |
| `make lint` | ruff 檢查（含 bandit 安全規則） |
| `make cover` | 全部測試加覆蓋率報告（需要靶場） |

---

## 架構

```mermaid
flowchart LR
  U[rlsentry scan] --> S{{safety 層<br/>授權閘門・唯讀・限速・遮罩}}
  S --> M1[M1 Recon<br/>抓 JS bundle：URL、key、表名]
  M1 --> M2[M2 Discovery<br/>PostgREST OpenAPI]
  M2 --> M3[M3 Probe<br/>anon / A / B × 表 × 操作]
  M3 --> M4[M4 Whitebox<br/>splinter 交叉比對]
  M4 --> M5[M5 Report<br/>HTML・JSON・SARIF・MD]
  P[(expected_policy.yaml)] --> M3
  DB[(Postgres<br/>只在 dev/ci)] -. canary 列・驗證 .-> M3
  DB -.-> M4
```

| 模組 | 檔案 | 做什麼 |
| --- | --- | --- |
| safety | `rlsentry/safety.py` | 所有請求的唯一出口：只連授權過的主機；audit 模式在送出前就擋掉 GET／HEAD 以外的請求；限速；金鑰遮罩 |
| M1 Recon | `rlsentry/recon.py` | 下載前端與它的 JS chunk，找出 Supabase URL、被打包進去的 key（解 JWT 看 role）、程式裡用到的表與 RPC |
| M2 Discovery | `rlsentry/discovery.py` | 從 PostgREST OpenAPI 列出所有表、view、函式；被關掉時改用 bundle 裡的名稱 |
| 身分 | `rlsentry/identities.py` | 用測試帳號登入取得 A、B 的 token |
| 預期政策 | `rlsentry/policy.py` | 讀 YAML、決定每個物件的預期權限與主人欄位 |
| M3 Probe | `rlsentry/probe.py`、`rlsentry/db.py` | 核心。讀取只用 `HEAD` + `Prefer: count=exact`；寫入只打 canary 列並到資料庫驗證；user_metadata 提權、跨租戶逃逸鏈；以 anon 身分在必定 rollback 的交易中呼叫函式 |
| M4 Whitebox | `rlsentry/whitebox.py` | 執行內附的 splinter，標出 confirmed／probe-only／lint-only |
| M5 Report | `rlsentry/findings.py`、`rlsentry/report/` | 規則、嚴重度、重現指令（金鑰以環境變數代替）、修補 SQL；HTML／JSON／SARIF／Markdown |

---

## 成果

完整數據見 [bench/results/RESULTS.md](bench/results/RESULTS.md)，範例報告見 [docs/sample-report/](docs/sample-report/)。

| | audit | dev |
| --- | --- | --- |
| 漏洞格（ground truth） | 11 | 34 |
| Recall | **100%** | **100%** |
| 對照格 | 72 | 278 |
| 誤報率 | **0%** | **0%** |
| 資料寫入請求／Postgres 寫入列 | **0 / 0** | 194 / 已全部清除（所有表內容前後 checksum 一致） |
| 掃描時間（整個靶場） | 1.0 s | 3.1 s |
| 50 張表 | 1.2 s | 3.6 s |

（時間會隨機器不同而改變；以上是 Apple Silicon 筆電上的一次執行。）

- 14 個情境中有 **5 個是 probe-only**，splinter 沒有任何警告：anon 可讀（S02）、BOLA 讀取（S03）、多租戶逃逸（S08）、使用者自改 `is_admin`（S11）、service_role key 在前端（S12）。
- splinter 對 4 個無法利用的對照物件發出警告（C14、C17、C18，以及 S19 的安全版：anon 能呼叫、但函式會先檢查身分），RLSentry 全部保持安靜。
- **外部驗證**：掃描 Supabase 官方三個範例 app（未做任何設定），找到 slack-clone 範例中未登入就能建立帳號的 `create_user` 函式（動態證實、會寫入 `auth.users`），其餘回報經人工確認都是刻意公開的資料。詳見 [bench/results/TEMPLATES.md](bench/results/TEMPLATES.md)。
- **真實 app 實測**：在 GitHub 搜尋 Lovable、Bolt 加 Supabase 的公開專案，有 migration 的 112 個全部納入，不先挑選。
  - 75 個能只靠 migration 在本機重建，其餘 37 個的 migration 本身就跑不完，不計入。
  - 用 dev 模式、不給 expected policy 掃描，再逐一人工判讀：**15 個（20%）有真的漏洞**，其中 9 個不用登入就能改或刪資料。
  - 另有 8 個要看 app 用途才能判定（不計入漏洞）、22 個只有刻意公開的資料、30 個沒有任何發現。
  - 最嚴重的外洩中，有 4 個 splinter 完全沒警告。反過來，沒有漏洞的 52 個 app 裡，splinter 對 41 個仍有警告。
  - 全程只用公開的 migration、測試帳號和假資料，沒有連線到任何正式網站。為了保護使用者，不公開這些 app 的名稱。
- **測試**：64 個測試（含端到端），程式碼覆蓋率 91%（`make cover`）。

---

## RLSentry 本身的安全設計

- **授權閘門**：只連 localhost 或你用 `--allow-host` 明確授權的主機，HTTP 和 dev／ci 的資料庫連線都一樣。
- **audit 強制唯讀**：GET／HEAD 以外的請求在程式層送出前就被擋下（唯一例外是用你自己的測試帳號登入取得 token），benchmark 用 Postgres 統計與全表 checksum 驗證 0 寫入。
- **不下載資料列**：讀取表格只問「看得到幾筆」。只有兩種情況會讀回內容：測試帳號自己的租戶 id，以及判斷函式的單一回傳值是不是空的（只留下判斷結果，不記錄內容）。
- **不改動別人的資料**：寫入探測只針對 RLSentry 自己建立的 canary 列，結果到資料庫驗證，結束後全部刪除；若主鍵與既有資料衝突就直接略過，不會動到原本的列。受保護欄位（例如 `is_admin`）是用測試帳號自己的列測，就算中途斷線也會還原。
- **報告不含真實資料**：有些表的 canary 需要參考既有資料列才建得起來，這時報告只保留主鍵和擁有者，其他欄位值不顯示。
- **函式探測一定 rollback**：在交易中以 anon 身分呼叫，用 `pg_stat_xact_*` 看它改了哪些表，然後一律 rollback，並設 3 秒逾時與 1 秒鎖等待上限。
- **不外洩金鑰**：報告、log、JSON 中的 JWT 與 `sb_secret_` 一律遮罩；重現指令用 `$SUPABASE_ANON_KEY`、`$USER_A_TOKEN` 代替；金鑰與測試帳號密碼只能用環境變數（或 `--env-file`）提供，沒有對應的指令列參數。
- **報告本身不會被打**：物件名稱來自目標、視為不可信。HTML 全部 escape，並加上 `default-src 'none'` 的 CSP；SQL 識別字一律 quote，名稱裡的換行等控制字元也會轉義，跳不出 SQL 註解；curl 參數用 `shlex.quote`；Markdown 跳脫特殊字元。都有單元測試。
- **限速**：遠端主機預設每秒 10 個請求。
- **repo 本身**：CI 跑 ruff（含 bandit 規則）、pytest、gitleaks。repo 裡沒有任何金鑰或密碼：靶場的 key 在建置時才從 `supabase status` 讀取，測試帳號的密碼由 [`lab/lab_users.py`](lab/lab_users.py) 在你的電腦上隨機產生，只存在被 git 忽略的 `lab/lab.env`。
- 完整的威脅模型（STRIDE，12 項威脅與對應的測試）見 [docs/threat-model.md](docs/threat-model.md)，漏洞回報方式見 [SECURITY.md](SECURITY.md)。

---

## 已知限制

- **只支援 Supabase**（PostgREST + GoTrue）。Firebase、自架 API 不支援；Supabase Storage bucket 規則與 Realtime 頻道權限尚未涵蓋。
- **audit 只能測讀取**：寫入類與函式副作用需要 dev／ci，也就需要測試環境的資料庫連線。
- **主人欄位必須存 user id**：如果表用 email 當主人欄位，「別人的資料」判斷會誤報。
- **函式探測用無害的假參數**：如果函式只在特定參數下才會寫入，可能測不到，這部分由 splinter 警告補位。會連到 Postgres 外部的函式（例如 `dblink`、`http`）無法被 rollback，所以 dev／ci 只該指向本機或 staging 資料庫。
- **沒有 expected policy 時**，刻意公開的資料也會被列出來，需要人工確認後宣告。

---

## 倫理

只掃描你擁有或已獲書面授權的系統。本專案的測試都在自己的電腦上進行：本機靶場、自己部署的官方範例，以及只用公開 migration 在本機重建的真實 app。我們沒有掃描任何第三方的正式網站，也不公開有漏洞的 app 名稱。

---

## 專案結構

```
rlsentry/              掃描器
  cli.py               指令列介面
  scan.py              掃描流程（M1→M5）
  safety.py            授權閘門、唯讀、限速、遮罩
  recon.py             M1 前端偵察
  discovery.py         M2 自動探索
  identities.py        測試帳號登入
  policy.py            預期政策
  probe.py, db.py      M3 探測與資料庫驗證
  whitebox.py          M4 splinter
  findings.py          規則、嚴重度、修補 SQL
  report/              HTML、SARIF、Markdown 輸出
  data/splinter.sql    內附的 splinter（PostgreSQL License）
lab/                   靶場：supabase/migrations（14 個情境＋對照組）、seed、ground_truth.yaml、
                       expected_policy.yaml、demo-app/
bench/                 benchmark（run.py）與外部驗證（templates.py），結果在 bench/results/
tests/                 單元測試與端到端測試
docs/                  威脅模型、範例報告
examples/              CI Demo 用的錯誤 migration
schema/                findings.json 的 JSON Schema
action.yml             GitHub Action
.github/workflows/     CI（lint、測試、gitleaks）與靶場端到端
```

MIT License。內附的 `rlsentry/data/splinter.sql` 為 Supabase 以 PostgreSQL License 釋出。
