-- Copy into lab/supabase/migrations/ to watch the CI gate fail.
-- A typical "it works now!" fix: the dashboard showed nothing, so the policy
-- was loosened to every signed-in user. Every customer can now read every
-- other customer's payments (BOLA).
create table public.payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount integer not null default 0,
  card_last4 text not null default '0000'
);
alter table public.payments enable row level security;
create policy "payments are visible" on public.payments for select to authenticated using (true);
create policy "own payments" on public.payments for insert to authenticated with check ((select auth.uid()) = user_id);
insert into public.payments (user_id, amount) select id, 4200 from auth.users;
