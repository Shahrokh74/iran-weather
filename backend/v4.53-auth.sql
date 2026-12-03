-- Shahrokh Weather V4.53 account system
-- Run only after the existing V4.52 community schema has been installed.
-- Never put the Supabase service-role key in browser code or GitHub.

create table if not exists public.email_verification_requests (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  display_name text not null check (char_length(display_name) between 1 and 40),
  region text not null check (char_length(region) between 1 and 70),
  status text not null default 'pending'
    check (status in ('pending','code_issued','verified','rejected')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists email_verification_requests_email_created_idx
  on public.email_verification_requests (lower(email), created_at desc);

create unique index if not exists email_verification_requests_one_open_per_email
  on public.email_verification_requests (lower(email))
  where status in ('pending','code_issued');

create table if not exists public.email_verification_codes (
  request_id uuid primary key references public.email_verification_requests(id) on delete cascade,
  code_hmac text not null,
  expires_at timestamptz not null,
  attempts integer not null default 0 check (attempts between 0 and 5),
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.user_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 40),
  region text not null check (char_length(region) between 1 and 70),
  created_at timestamptz not null default now()
);

alter table public.email_verification_requests enable row level security;
alter table public.email_verification_codes enable row level security;
alter table public.user_profiles enable row level security;

revoke all on public.email_verification_requests from anon, authenticated;
revoke all on public.email_verification_codes from anon, authenticated;
revoke all on public.user_profiles from anon, authenticated;

-- Public profile fields only; email and internal IDs are never exposed by this table.
grant select (display_name, region, created_at) on public.user_profiles to anon, authenticated;
drop policy if exists "public profile fields readable" on public.user_profiles;
create policy "public profile fields readable"
  on public.user_profiles for select to anon, authenticated using (true);

grant select (display_name, region, created_at) on public.user_profiles to anon, authenticated;

-- All inserts/updates to verification tables and profiles are performed by Edge Functions
-- using the service-role key, which must remain server-side.
