-- RLSentry lab: multi-tenant, SECURITY DEFINER, column-privilege scenarios
-- plus the "intentionally public" controls.

------------------------------------------------------------------------------
-- 08  Multi-tenant: membership table lets users add themselves to any org,
--     which then unlocks that org's documents (tenant escape).
create table public.v08_orgs (id uuid primary key default gen_random_uuid(), name text not null);
create table public.v08_org_members (
  org_id uuid not null references public.v08_orgs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  primary key (org_id, user_id)
);
create table public.v08_org_docs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.v08_orgs(id) on delete cascade,
  content text not null default ''
);
alter table public.v08_orgs enable row level security;
alter table public.v08_org_members enable row level security;
alter table public.v08_org_docs enable row level security;
create policy v08_members_read_own on public.v08_org_members for select to authenticated using (user_id = (select auth.uid()));
create policy v08_members_self_join on public.v08_org_members for insert to authenticated with check (user_id = (select auth.uid()));
create policy v08_orgs_member_read on public.v08_orgs for select to authenticated
  using (id in (select org_id from public.v08_org_members where user_id = (select auth.uid())));
create policy v08_docs_member_read on public.v08_org_docs for select to authenticated
  using (org_id in (select org_id from public.v08_org_members where user_id = (select auth.uid())));

create table public.s08_orgs (id uuid primary key default gen_random_uuid(), name text not null);
create table public.s08_org_members (
  org_id uuid not null references public.s08_orgs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  primary key (org_id, user_id)
);
create table public.s08_org_docs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.s08_orgs(id) on delete cascade,
  content text not null default ''
);
alter table public.s08_orgs enable row level security;
alter table public.s08_org_members enable row level security;
alter table public.s08_org_docs enable row level security;
create policy s08_members_read_own on public.s08_org_members for select to authenticated using (user_id = (select auth.uid()));
-- no insert policy: membership is only granted by an admin-side invite flow
create policy s08_orgs_member_read on public.s08_orgs for select to authenticated
  using (id in (select org_id from public.s08_org_members where user_id = (select auth.uid())));
create policy s08_docs_member_read on public.s08_org_docs for select to authenticated
  using (org_id in (select org_id from public.s08_org_members where user_id = (select auth.uid())));

------------------------------------------------------------------------------
-- 09  View without security_invoker runs as its owner and skips RLS.
create table public.v09_salaries (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount integer not null default 0
);
alter table public.v09_salaries enable row level security;
create policy v09_own on public.v09_salaries for select to authenticated using ((select auth.uid()) = user_id);
create view public.v09_salary_view as select id, user_id, amount from public.v09_salaries;

create table public.s09_salaries (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount integer not null default 0
);
alter table public.s09_salaries enable row level security;
create policy s09_own on public.s09_salaries for select to authenticated using ((select auth.uid()) = user_id);
create view public.s09_salary_view with (security_invoker = true) as select id, user_id, amount from public.s09_salaries;

------------------------------------------------------------------------------
-- 10  SECURITY DEFINER function callable by anon returns every row.
create table public.v10_contacts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null default ''
);
alter table public.v10_contacts enable row level security;
create policy v10_own on public.v10_contacts for select to authenticated using ((select auth.uid()) = user_id);
create function public.v10_list_contacts() returns setof public.v10_contacts
  language sql stable security definer set search_path = '' as $$ select * from public.v10_contacts $$;

create table public.s10_contacts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null default ''
);
alter table public.s10_contacts enable row level security;
create policy s10_own on public.s10_contacts for select to authenticated using ((select auth.uid()) = user_id);
create function public.s10_list_contacts() returns setof public.s10_contacts
  language sql stable security invoker set search_path = '' as $$ select * from public.s10_contacts $$;

------------------------------------------------------------------------------
-- 11  Users may update their own profile, including the is_admin column.
create table public.v11_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  is_admin boolean not null default false
);
alter table public.v11_profiles enable row level security;
create policy v11_read_own on public.v11_profiles for select to authenticated using ((select auth.uid()) = id);
create policy v11_update_own on public.v11_profiles for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

create table public.s11_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  is_admin boolean not null default false
);
alter table public.s11_profiles enable row level security;
create policy s11_read_own on public.s11_profiles for select to authenticated using ((select auth.uid()) = id);
create policy s11_update_own on public.s11_profiles for update to authenticated
  using ((select auth.uid()) = id) with check ((select auth.uid()) = id);
revoke update on public.s11_profiles from anon, authenticated;
grant update (display_name) on public.s11_profiles to authenticated;

------------------------------------------------------------------------------
-- Controls that must NOT be reported.
-- x14: RLS on, zero policies. Nobody can reach it through the API.
--      splinter reports it (rls_enabled_no_policy) but there is no exposure.
create table public.x14_audit_log (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  action text not null default ''
);
alter table public.x14_audit_log enable row level security;

-- c15: public product catalog, intentionally readable by anyone.
create table public.c15_products (
  id uuid primary key default gen_random_uuid(),
  name text not null default '',
  price integer not null default 0
);
alter table public.c15_products enable row level security;
create policy c15_public_read on public.c15_products for select to anon, authenticated using (true);

-- c16: public stats function, intentionally callable by anyone.
create function public.c16_public_stats() returns json
  language sql stable security invoker set search_path = '' as $$
  select json_build_object('products', (select count(*) from public.c15_products)) $$;

-- c17: contact form: anyone may submit, nobody may read back.
create table public.c17_feedback (
  id uuid primary key default gen_random_uuid(),
  message text not null default '',
  created_at timestamptz not null default now()
);
alter table public.c17_feedback enable row level security;
create policy c17_submit on public.c17_feedback for insert to anon, authenticated with check (true);
