-- Lab-only test accounts in the local Supabase started by `make lab`.
-- They get an unknown random password here; lab/lab_users.py then sets the
-- passwords RLSentry signs in with, generated locally and kept in lab/lab.env
-- (git-ignored). No password is stored in this repository.
do $$
declare
  u record;
begin
  for u in select * from (values
      ('a1111111-1111-4111-8111-111111111111'::uuid, 'alice@lab.test'),
      ('b2222222-2222-4222-8222-222222222222'::uuid, 'bob@lab.test'),
      ('c3333333-3333-4333-8333-333333333333'::uuid, 'carol@lab.test')
    ) as t(id, email)
  loop
    insert into auth.users (instance_id, id, aud, role, email, encrypted_password,
      email_confirmed_at, raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
      confirmation_token, email_change, email_change_token_new, recovery_token)
    values ('00000000-0000-0000-0000-000000000000', u.id, 'authenticated', 'authenticated',
      u.email, extensions.crypt(gen_random_uuid()::text, extensions.gen_salt('bf')), now(),
      '{"provider":"email","providers":["email"]}', '{}', now(), now(), '', '', '', '');
    insert into auth.identities (id, user_id, provider_id, identity_data, provider,
      last_sign_in_at, created_at, updated_at)
    values (gen_random_uuid(), u.id, u.id::text,
      jsonb_build_object('sub', u.id::text, 'email', u.email), 'email', now(), now(), now());
  end loop;
end $$;

-- Same rows in every owner-scoped table: alice 2, bob 2, carol 1.
do $$
declare
  t text;
  owners uuid[] := array[
    'a1111111-1111-4111-8111-111111111111', 'a1111111-1111-4111-8111-111111111111',
    'b2222222-2222-4222-8222-222222222222', 'b2222222-2222-4222-8222-222222222222',
    'c3333333-3333-4333-8333-333333333333']::uuid[];
  o uuid;
begin
  foreach t in array array['v01_notes','s01_notes','v02_messages','s02_messages',
      'v03_orders','s03_orders','v04_posts','s04_posts','v05_documents','s05_documents',
      'v06_comments','s06_comments','v07_invoices','s07_invoices','v13_todos','s13_todos','x18_drafts']
  loop
    foreach o in array owners loop
      execute format('insert into public.%I (user_id, title, body) values ($1, $2, $3)', t)
        using o, 'private ' || t, 'secret body of ' || o::text;
    end loop;
  end loop;
  foreach o in array owners loop
    insert into public.x14_audit_log (user_id, action) values (o, 'login');
    insert into public.v09_salaries (user_id, amount) values (o, 100000);
    insert into public.s09_salaries (user_id, amount) values (o, 100000);
    insert into public.v10_contacts (user_id, email) values (o, o::text || '@private.test');
    insert into public.s10_contacts (user_id, email) values (o, o::text || '@private.test');
  end loop;
end $$;

insert into public.v11_profiles (id, display_name) values
  ('a1111111-1111-4111-8111-111111111111', 'Alice'),
  ('b2222222-2222-4222-8222-222222222222', 'Bob'),
  ('c3333333-3333-4333-8333-333333333333', 'Carol');
insert into public.s11_profiles (id, display_name) select id, display_name from public.v11_profiles;

-- Two tenants: alice's org and bob's org, two documents each.
insert into public.v08_orgs (id, name) values
  ('0a000000-0000-4000-8000-00000000000a', 'Alice Corp'),
  ('0b000000-0000-4000-8000-00000000000b', 'Bob Inc');
insert into public.v08_org_members (org_id, user_id) values
  ('0a000000-0000-4000-8000-00000000000a', 'a1111111-1111-4111-8111-111111111111'),
  ('0b000000-0000-4000-8000-00000000000b', 'b2222222-2222-4222-8222-222222222222');
insert into public.v08_org_docs (org_id, content) values
  ('0a000000-0000-4000-8000-00000000000a', 'Alice Corp roadmap'),
  ('0a000000-0000-4000-8000-00000000000a', 'Alice Corp payroll'),
  ('0b000000-0000-4000-8000-00000000000b', 'Bob Inc roadmap'),
  ('0b000000-0000-4000-8000-00000000000b', 'Bob Inc payroll');
insert into public.s08_orgs select * from public.v08_orgs;
insert into public.s08_org_members select * from public.v08_org_members;
insert into public.s08_org_docs (org_id, content) select org_id, content from public.v08_org_docs;

insert into public.c15_products (name, price) values ('Sticker', 50), ('Mug', 300), ('Hoodie', 900);
insert into public.c17_feedback (message) values ('first!');

-- S19 wallets
insert into public.v19_wallets (user_id, credits) values
  ('a1111111-1111-4111-8111-111111111111', 10), ('b2222222-2222-4222-8222-222222222222', 10),
  ('c3333333-3333-4333-8333-333333333333', 10);
insert into public.s19_wallets (user_id, credits) select user_id, credits from public.v19_wallets;
