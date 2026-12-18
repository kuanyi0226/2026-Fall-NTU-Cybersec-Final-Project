## 🚨 RLSentry: 33 finding(s)

profile `dev` · 314 checks on 41 objects · 4.5 s · critical 11 · high 19 · medium 3 · probe-only 6 · lint-only 6

| | Severity | Rule | Object | 說明 | Source |
| --- | --- | --- | --- | --- | --- |
|  | critical | `RPC-ANON-WRITE` | `rpc/v19_grant_credits` | 未登入就能呼叫函式改動資料庫 | confirmed |
|  | critical | `RLS-ANON-DELETE` | `v01_notes` | 未登入就能刪除資料 | confirmed |
|  | critical | `RLS-ANON-INSERT` | `v01_notes` | 未登入就能新增資料 | confirmed |
|  | critical | `RLS-ANON-UPDATE` | `v01_notes` | 未登入就能修改資料 | confirmed |
|  | critical | `RLS-PRIVESC-METADATA` | `v07_invoices` | 改自己的 user_metadata 就能提權 | confirmed |
|  | critical | `RLS-TENANT-ESCAPE` | `v08_org_docs` | 可以自己加入別的組織並讀取其資料 | probe-only |
|  | critical | `RLS-TENANT-ESCAPE` | `v08_orgs` | 可以自己加入別的組織並讀取其資料 | probe-only |
|  | critical | `RLS-PRIVESC-COLUMN` | `v11_profiles` | 使用者可以自己修改權限欄位（提權） | probe-only |
|  | critical | `RLS-ANON-DELETE` | `v13_todos` | 未登入就能刪除資料 | confirmed |
|  | critical | `RLS-ANON-INSERT` | `v13_todos` | 未登入就能新增資料 | confirmed |
|  | critical | `RLS-ANON-UPDATE` | `v13_todos` | 未登入就能修改資料 | confirmed |
|  | high | `RPC-ANON-DATA` | `rpc/v10_list_contacts` | 未登入就能透過函式拿到資料 | confirmed |
|  | high | `RPC-BOLA` | `rpc/v10_list_contacts` | 函式會回傳別人的資料 | confirmed |
|  | high | `RLS-ANON-READ` | `v01_notes` | 未登入就能讀取資料 | confirmed |
|  | high | `RLS-BOLA-DELETE` | `v01_notes` | 可以刪除別人的資料 | confirmed |
|  | high | `RLS-INSERT-SPOOF` | `v01_notes` | 可以冒用別人身分新增資料 | confirmed |
|  | high | `RLS-BOLA-READ` | `v01_notes` | 可以讀到別人的資料（BOLA） | confirmed |
|  | high | `RLS-BOLA-UPDATE` | `v01_notes` | 可以修改別人的資料 | confirmed |
|  | high | `RLS-ANON-READ` | `v02_messages` | 未登入就能讀取資料 | probe-only |
|  | high | `RLS-BOLA-READ` | `v03_orders` | 可以讀到別人的資料（BOLA） | probe-only |
|  | high | `RLS-INSERT-SPOOF` | `v04_posts` | 可以冒用別人身分新增資料 | confirmed |
|  | high | `RLS-BOLA-DELETE` | `v06_comments` | 可以刪除別人的資料 | confirmed |
|  | high | `RLS-AUTH-INSERT` | `v08_org_members` | 登入者可在不該新增的地方新增資料 | probe-only |
|  | high | `RLS-ANON-READ` | `v09_salary_view` | 未登入就能讀取資料 | confirmed |
|  | high | `RLS-BOLA-READ` | `v09_salary_view` | 可以讀到別人的資料（BOLA） | confirmed |
|  | high | `RLS-ANON-READ` | `v13_todos` | 未登入就能讀取資料 | confirmed |
|  | high | `RLS-BOLA-DELETE` | `v13_todos` | 可以刪除別人的資料 | confirmed |
|  | high | `RLS-INSERT-SPOOF` | `v13_todos` | 可以冒用別人身分新增資料 | confirmed |
|  | high | `RLS-BOLA-READ` | `v13_todos` | 可以讀到別人的資料（BOLA） | confirmed |
|  | high | `RLS-BOLA-UPDATE` | `v13_todos` | 可以修改別人的資料 | confirmed |
|  | medium | `RLS-OWNER-TRANSFER` | `v01_notes` | 可以把資料轉移到別人名下 | confirmed |
|  | medium | `RLS-OWNER-TRANSFER` | `v05_documents` | 可以把資料轉移到別人名下 | confirmed |
|  | medium | `RLS-OWNER-TRANSFER` | `v13_todos` | 可以把資料轉移到別人名下 | confirmed |

Full report (evidence, repro, fix SQL): the `rlsentry-report` artifact → `report.html`.
