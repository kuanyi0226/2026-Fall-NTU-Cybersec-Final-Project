# 外部驗證：掃描 Supabase 官方範例 app

`lab/` 的靶場是我們自己寫的，在上面拿滿分本身證明不了太多。所以另外把 Supabase 官方 repo 的三個範例 app（pinned commit `ac671e0`）部署到本機，**不給任何 expected policy**，用預設的保守政策掃描，就像外部稽核者第一次看到一個專案。每一筆結果都由人工判讀。

重現：`make lab && make templates`（原始輸出在 `template-*.json`）。

| 範例 | RLSentry 回報 | 人工判讀 |
| --- | --- | --- |
| todo-list | 無 | ✅ 正確。範本的四條 policy 都綁 `auth.uid() = user_id`，沒有誤報。 |
| user-management | `RLS-ANON-READ` 與 `RLS-BOLA-READ` @ `profiles` | ⚠️ 存取是真的，但屬於刻意設計：policy 名稱就叫 "Public profiles are viewable by everyone."。在 expected policy 加一行 `profiles: {owner_column: id, anon: {select: all}, authenticated: {select: all}}` 就會安靜。 |
| slack-clone | `RLS-BOLA-READ` @ `channels`、`messages`、`users` | ⚠️ 存取是真的，屬於刻意設計：聊天室本來就讓所有登入者讀所有頻道與訊息（"Allow logged-in read access"）。 |
| slack-clone（dev） | `RPC-ANON-WRITE` @ `rpc/create_user`（critical） | ❌ **真漏洞**。RLSentry 以 anon 身分、在一定會 rollback 的交易裡呼叫它，發現會寫入 `auth.users` 和 `public.users`。我們也手動用 HTTP 驗證：只用公開的 anon key 呼叫 `POST /rest/v1/rpc/create_user` 回 200，並真的建出一個帳號，等於繞過正常註冊流程。splinter 也有警告（confirmed）。 |
| slack-clone（M4 lint-only） | `*_security_definer_function_executable` @ `authorize` | 🔇 anon 可以呼叫，但它只讀權限表、不寫資料，實測沒有副作用，所以 RLSentry 不報，只列為 lint-only。 |
| user-management（M4 lint-only） | `*_security_definer_function_executable` @ `handle_new_user` | 🔇 splinter 雜訊：這是 `returns trigger` 的函式，PostgREST 不能直接呼叫。 |
| slack-clone（M4 lint-only） | `rls_enabled_no_policy` @ `role_permissions` | 🔇 表被鎖死，不是外洩。 |

## 結論

1. **工具本身零錯誤**：RLSentry 回報的 7 筆都真實存在，沒有一筆是工具誤判。
2. **其中 6 筆是「刻意公開」的資料**。沒有 expected policy 時，預設政策故意保守（寧可多問一句「這是你要的嗎？」），所以 expected policy 是產品必要的一環，不是可有可無。
3. **唯一的真漏洞（`create_user`）被動態探測直接證實**，而且有證據：會寫入哪些表、幾列。splinter 對同類函式一共警告了 4 個（`create_user`、`authorize`、兩個範例各一個 `handle_new_user`），其中只有 1 個真的能被利用。RLSentry 只報這 1 個，其他 3 個放在 lint-only。
4. audit 與 dev 的差異：slack-clone 的 `users` 表用 `id` 參照 `auth.users` 當擁有者，只有 dev（有資料庫連線）能推斷出這件事；函式探測也只在 dev／ci 執行。所以這兩項 audit 都沒報。
