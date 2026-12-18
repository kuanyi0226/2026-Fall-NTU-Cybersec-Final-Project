-- RLSentry lab: owner-scoped scenarios.
-- Every vulnerable table vNN_* has a correctly configured twin sNN_* with the
-- same shape. Both get identical seed rows, so the safe twin is the control
-- group used to measure the false-positive rate.

-- Helper that stamps out a standard "notes" style owner table.
create or replace function public._lab_owner_table(tbl text) returns void
language plpgsql as $$
begin
  execute format($f$
    create table public.%I (
      id uuid primary key default gen_random_uuid(),
      user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
      title text not null default '',
      body text,
      created_at timestamptz not null default now()
    )$f$, tbl);
end $$;

-- Helper that adds the four correct owner policies.
create or replace function public._lab_owner_policies(tbl text, skip text[] default '{}') returns void
language plpgsql as $$
begin
  execute format('alter table public.%I enable row level security', tbl);
  if not ('select' = any(skip)) then
    execute format('create policy %I on public.%I for select to authenticated using ((select auth.uid()) = user_id)', tbl || '_own_select', tbl);
  end if;
  if not ('insert' = any(skip)) then
    execute format('create policy %I on public.%I for insert to authenticated with check ((select auth.uid()) = user_id)', tbl || '_own_insert', tbl);
  end if;
  if not ('update' = any(skip)) then
    execute format('create policy %I on public.%I for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id)', tbl || '_own_update', tbl);
  end if;
  if not ('delete' = any(skip)) then
    execute format('create policy %I on public.%I for delete to authenticated using ((select auth.uid()) = user_id)', tbl || '_own_delete', tbl);
  end if;
end $$;

------------------------------------------------------------------------------
-- 01  RLS never enabled (the classic CVE-2025-48757 pattern)
select public._lab_owner_table('v01_notes');
select public._lab_owner_table('s01_notes');
select public._lab_owner_policies('s01_notes');

-- 02  anon can read everything: "USING (true)" granted to anon
select public._lab_owner_table('v02_messages');
select public._lab_owner_policies('v02_messages');
create policy v02_public_read on public.v02_messages for select to anon using (true);
select public._lab_owner_table('s02_messages');
select public._lab_owner_policies('s02_messages');

-- 03  BOLA: policy only checks "is logged in", not "is the owner"
select public._lab_owner_table('v03_orders');
select public._lab_owner_policies('v03_orders', array['select']);
create policy v03_logged_in_read on public.v03_orders for select to authenticated using (true);
select public._lab_owner_table('s03_orders');
select public._lab_owner_policies('s03_orders');

-- 04  INSERT does not bind the owner column: users can write as someone else
select public._lab_owner_table('v04_posts');
select public._lab_owner_policies('v04_posts', array['insert']);
create policy v04_any_insert on public.v04_posts for insert to authenticated with check (true);
select public._lab_owner_table('s04_posts');
select public._lab_owner_policies('s04_posts');

-- 05  Shared workspace: everyone may read documents, but UPDATE has
--     WITH CHECK (true), so a user can plant / hand rows to another account.
select public._lab_owner_table('v05_documents');
select public._lab_owner_policies('v05_documents', array['select','update']);
create policy v05_team_read on public.v05_documents for select to authenticated using (true);
create policy v05_update on public.v05_documents for update to authenticated
  using ((select auth.uid()) = user_id) with check (true);
select public._lab_owner_table('s05_documents');
select public._lab_owner_policies('s05_documents', array['select']);
create policy s05_team_read on public.s05_documents for select to authenticated using (true);

-- 06  Forum: everyone may read comments (intended) and, by mistake,
--     DELETE USING (true) lets anyone delete anyone's comment.
select public._lab_owner_table('v06_comments');
select public._lab_owner_policies('v06_comments', array['select','delete']);
create policy v06_forum_read on public.v06_comments for select to authenticated using (true);
create policy v06_delete on public.v06_comments for delete to authenticated using (true);
select public._lab_owner_table('s06_comments');
select public._lab_owner_policies('s06_comments', array['select']);
create policy s06_forum_read on public.s06_comments for select to authenticated using (true);

-- x18 (control): the same permissive UPDATE / DELETE policies, but SELECT is
--     owner-only. Postgres only lets UPDATE/DELETE reach rows the caller can
--     SELECT, so this is NOT exploitable through the API, although splinter
--     warns about it (rls_policy_always_true).
select public._lab_owner_table('x18_drafts');
select public._lab_owner_policies('x18_drafts', array['update','delete']);
create policy x18_update on public.x18_drafts for update to authenticated
  using ((select auth.uid()) = user_id) with check (true);
create policy x18_delete on public.x18_drafts for delete to authenticated using (true);

-- 07  Admin check trusts user_metadata, which every user can edit for themselves
select public._lab_owner_table('v07_invoices');
select public._lab_owner_policies('v07_invoices', array['select']);
create policy v07_owner_or_admin on public.v07_invoices for select to authenticated
  using ((select auth.uid()) = user_id or (auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
select public._lab_owner_table('s07_invoices');
select public._lab_owner_policies('s07_invoices', array['select']);
create policy s07_owner_or_admin on public.s07_invoices for select to authenticated
  using ((select auth.uid()) = user_id or (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- 13  "Enable all access" template that AI builders love: FOR ALL USING (true)
select public._lab_owner_table('v13_todos');
alter table public.v13_todos enable row level security;
create policy "Enable all access" on public.v13_todos for all using (true) with check (true);
select public._lab_owner_table('s13_todos');
select public._lab_owner_policies('s13_todos');

drop function public._lab_owner_table(text);
drop function public._lab_owner_policies(text, text[]);
