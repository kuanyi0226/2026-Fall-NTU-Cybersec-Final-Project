-- S19: a SECURITY DEFINER function that anyone (even anon) can call and that
-- writes data. Nothing in its body checks who the caller is, and Postgres
-- grants EXECUTE to PUBLIC by default. Its parameters mean the HTTP probes
-- cannot exercise it safely; RLSentry calls it in a rolled-back transaction.

create table public.v19_wallets (
  user_id uuid primary key references auth.users(id) on delete cascade,
  credits integer not null default 0
);
alter table public.v19_wallets enable row level security;
create policy "own wallet" on public.v19_wallets for select to authenticated
  using ((select auth.uid()) = user_id);

create function public.v19_grant_credits(target uuid, amount integer)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.v19_wallets set credits = credits + amount where user_id = target;
end $$;

-- Safe twin: same function, but it checks the caller is an admin first.
-- splinter still warns that anon can execute a SECURITY DEFINER function;
-- RLSentry calls it, sees it refuse, and stays quiet.
create table public.s19_wallets (
  user_id uuid primary key references auth.users(id) on delete cascade,
  credits integer not null default 0
);
alter table public.s19_wallets enable row level security;
create policy "own wallet" on public.s19_wallets for select to authenticated
  using ((select auth.uid()) = user_id);

create function public.s19_grant_credits(target uuid, amount integer)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not coalesce((select is_admin from public.s11_profiles where id = (select auth.uid())), false) then
    raise exception 'admins only' using errcode = '42501';
  end if;
  update public.s19_wallets set credits = credits + amount where user_id = target;
end $$;
