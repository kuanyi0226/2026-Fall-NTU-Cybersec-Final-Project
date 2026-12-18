## 🚨 RLSentry: 11 finding(s)

profile `audit` · 86 checks on 42 objects · 1.0 s · critical 1 · high 10 · medium 0 · splinter not run

| | Severity | Rule | Object | 說明 | Source |
| --- | --- | --- | --- | --- | --- |
|  | critical | `KEY-SECRET-IN-BUNDLE` | `bundle` | service_role 萬能金鑰被打包進前端 | recon |
|  | high | `RPC-ANON-DATA` | `rpc/v10_list_contacts` | 未登入就能透過函式拿到資料 | probe |
|  | high | `RPC-BOLA` | `rpc/v10_list_contacts` | 函式會回傳別人的資料 | probe |
|  | high | `RLS-ANON-READ` | `v01_notes` | 未登入就能讀取資料 | probe |
|  | high | `RLS-BOLA-READ` | `v01_notes` | 可以讀到別人的資料（BOLA） | probe |
|  | high | `RLS-ANON-READ` | `v02_messages` | 未登入就能讀取資料 | probe |
|  | high | `RLS-BOLA-READ` | `v03_orders` | 可以讀到別人的資料（BOLA） | probe |
|  | high | `RLS-ANON-READ` | `v09_salary_view` | 未登入就能讀取資料 | probe |
|  | high | `RLS-BOLA-READ` | `v09_salary_view` | 可以讀到別人的資料（BOLA） | probe |
|  | high | `RLS-ANON-READ` | `v13_todos` | 未登入就能讀取資料 | probe |
|  | high | `RLS-BOLA-READ` | `v13_todos` | 可以讀到別人的資料（BOLA） | probe |

Full report (evidence, repro, fix SQL): the `rlsentry-report` artifact → `report.html`.
