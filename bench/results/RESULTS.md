# RLSentry benchmark results

Generated 2026-12-18T12:12:42+00:00 on the local lab (`lab/`, 13 vulnerable scenarios + 18 control objects).

## Detection

| Profile | Ground-truth cells | Detected | Recall | Control cells | False positives | FPR | Time |
| --- | --- | --- | --- | --- | --- | --- | --- |
| audit | 11 | 11 | 100.0% | 72 | 0 | 0.0% | 1.12 s |
| dev | 34 | 34 | 100.0% | 278 | 0 | 0.0% | 3.06 s |

## Scenario by scenario: RLSentry vs splinter (Supabase Security Advisor)

| # | Scenario | RLSentry dev | RLSentry audit | splinter | Category |
| --- | --- | --- | --- | --- | --- |
| S01 | RLS 未啟用 | ✓ | ✓ | rls_disabled_in_public | confirmed |
| S02 | anon 可讀（USING (true) 給 anon） | ✓ | ✓ | — | probe-only |
| S03 | BOLA：只檢查有登入、沒檢查擁有者 | ✓ | ✓ | — | probe-only |
| S04 | INSERT 沒綁定擁有者，可冒名寫入 | ✓ | n/a (needs writes) | rls_policy_always_true | confirmed |
| S05 | 共享文件：UPDATE 的 WITH CHECK (true)，可把資料轉給別人 | ✓ | n/a (needs writes) | rls_policy_always_true | confirmed |
| S06 | 論壇：DELETE USING (true)，可刪別人的留言 | ✓ | n/a (needs writes) | rls_policy_always_true | confirmed |
| S07 | 用使用者可自改的 user_metadata 判斷管理員 | ✓ | n/a (needs writes) | rls_references_user_metadata | confirmed |
| S08 | 多租戶：可自行加入任何組織，進而讀到別家資料 | ✓ | n/a (needs writes) | — | probe-only |
| S09 | SECURITY DEFINER view 繞過 RLS | ✓ | ✓ | security_definer_view | confirmed |
| S10 | SECURITY DEFINER 函式開放給 anon | ✓ | ✓ | anon_security_definer_function_executable, authenticated_security_definer_function_executable | confirmed |
| S11 | 使用者可以把自己的 is_admin 改成 true | ✓ | n/a (needs writes) | — | probe-only |
| S12 | service_role 金鑰被打包進前端 | ✓ | ✓ | — | probe-only |
| S13 | AI 範本常見的「Enable all access」FOR ALL USING (true) | ✓ | ✓ | rls_policy_always_true | confirmed |
| S19 | 任何人都能呼叫、會改資料的 SECURITY DEFINER 函式（幫任意帳號加點數） | ✓ | n/a (needs writes) | anon_security_definer_function_executable, authenticated_security_definer_function_executable | confirmed |

## Controls (must stay silent)

| # | Control | RLSentry | splinter |
| --- | --- | --- | --- |
| S01-safe | 安全對照組：RLS 未啟用 | silent ✓ | — |
| S02-safe | 安全對照組：anon 可讀（USING (true) 給 anon） | silent ✓ | — |
| S03-safe | 安全對照組：BOLA：只檢查有登入、沒檢查擁有者 | silent ✓ | — |
| S04-safe | 安全對照組：INSERT 沒綁定擁有者，可冒名寫入 | silent ✓ | — |
| S05-safe | 安全對照組：共享文件：UPDATE 的 WITH CHECK (true)，可把資料轉給別人 | silent ✓ | — |
| S06-safe | 安全對照組：論壇：DELETE USING (true)，可刪別人的留言 | silent ✓ | — |
| S07-safe | 安全對照組：用使用者可自改的 user_metadata 判斷管理員 | silent ✓ | — |
| S08-safe | 安全對照組：多租戶：可自行加入任何組織，進而讀到別家資料 | silent ✓ | — |
| S09-safe | 安全對照組：SECURITY DEFINER view 繞過 RLS | silent ✓ | — |
| S10-safe | 安全對照組：SECURITY DEFINER 函式開放給 anon | silent ✓ | — |
| S11-safe | 安全對照組：使用者可以把自己的 is_admin 改成 true | silent ✓ | — |
| S12-safe | 安全對照組：service_role 金鑰被打包進前端 | silent ✓ | — |
| S13-safe | 安全對照組：AI 範本常見的「Enable all access」FOR ALL USING (true) | silent ✓ | — |
| S19-safe | 安全對照組：任何人都能呼叫、會改資料的 SECURITY DEFINER 函式（幫任意帳號加點數） | silent ✓ | anon_security_definer_function_executable, authenticated_security_definer_function_executable |
| C14 | 有開 RLS 但沒有任何 policy（鎖死，不是漏洞） | silent ✓ | rls_enabled_no_policy |
| C15 | 刻意公開的商品目錄 | silent ✓ | — |
| C16 | 刻意公開的統計函式 | silent ✓ | — |
| C18 | UPDATE/DELETE 寫 (true) 但 SELECT 只限本人（無法利用，splinter 仍警告） | silent ✓ | rls_policy_always_true |
| C17 | 匿名可送出、不可讀回的意見表單 | silent ✓ | rls_policy_always_true |

## Safety

| Profile | HTTP requests | Data write requests | Postgres rows ins/upd/del | Tables whose content changed | user_metadata changed |
| --- | --- | --- | --- | --- | --- |
| audit | 134 | 0 | 0/0/0 | 0 | no |
| dev | 386 | 194 | 193/11/169 | 0 | no |

Audit must show 0 everywhere. Dev deliberately writes canary rows and then removes them, so its row counters move but no table's content may change.

## Speed: 50 tables

| Profile | Seconds | HTTP requests |
| --- | --- | --- |
| audit | 1.15 | 155 |
| dev | 4.21 | 607 |
