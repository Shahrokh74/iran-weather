-- Shahrokh Weather V4.52 shared community schema
-- Run this in Supabase SQL Editor. Do not expose the service_role key in the website.
create extension if not exists pgcrypto;

create table if not exists public.community_posts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 40),
  region text not null check (char_length(region) between 1 and 70),
  phone_private text null check (phone_private is null or char_length(phone_private) <= 24),
  condition text not null,
  message text not null check (char_length(message) between 1 and 400),
  created_at timestamptz not null default now()
);
create table if not exists public.community_likes (
  post_id uuid not null references public.community_posts(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key(post_id,user_id)
);
create table if not exists public.community_flags (
  post_id uuid not null references public.community_posts(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key(post_id,user_id)
);
create table if not exists public.community_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.community_posts enable row level security;
alter table public.community_likes enable row level security;
alter table public.community_flags enable row level security;
alter table public.community_admins enable row level security;

-- Public users can only read the explicitly public columns through the view below.
revoke all on public.community_posts from anon, authenticated;
grant insert (user_id,display_name,region,phone_private,condition,message) on public.community_posts to authenticated;
grant select (id,display_name,region,condition,message,created_at) on public.community_posts to anon, authenticated;

drop policy if exists "public can read posts" on public.community_posts;
create policy "public can read posts" on public.community_posts for select to anon, authenticated using (true);
drop policy if exists "users insert own posts" on public.community_posts;
create policy "users insert own posts" on public.community_posts for insert to authenticated with check (auth.uid() = user_id);

revoke all on public.community_likes from anon, authenticated;
grant insert (post_id,user_id) on public.community_likes to authenticated;
drop policy if exists "users like as themselves" on public.community_likes;
create policy "users like as themselves" on public.community_likes for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "users can read likes for counts" on public.community_likes;
create policy "users can read likes for counts" on public.community_likes for select to anon, authenticated using (true);
grant select (post_id) on public.community_likes to anon, authenticated;

revoke all on public.community_flags from anon, authenticated;
grant insert (post_id,user_id) on public.community_flags to authenticated;
drop policy if exists "users flag as themselves" on public.community_flags;
create policy "users flag as themselves" on public.community_flags for insert to authenticated with check (auth.uid() = user_id);

revoke all on public.community_admins from anon, authenticated;
drop policy if exists "admins can read admin list" on public.community_admins;
create policy "admins can read admin list" on public.community_admins for select to authenticated using (auth.uid() = user_id);

create or replace view public.community_feed as
select p.id,p.display_name,p.region,p.condition,p.message,p.created_at,
       (select count(*) from public.community_likes l where l.post_id=p.id) as likes_count
from public.community_posts p;
grant select on public.community_feed to anon, authenticated;

-- Add your own authenticated admin account only after creating it in Supabase Auth:
-- insert into public.community_admins(user_id) values ('YOUR-AUTH-USER-UUID');
-- Only this table's membership grants access to the private admin Edge Function.
