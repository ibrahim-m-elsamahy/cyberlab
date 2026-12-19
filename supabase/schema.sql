-- CyberLab account progress storage.
-- Run this once in Supabase Dashboard -> SQL Editor.
-- Each signed-in user can only read/write their own progress row.

create table if not exists public.user_progress (
  user_id uuid primary key references auth.users (id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.user_progress enable row level security;

grant select, insert, update on public.user_progress to authenticated;

drop policy if exists "user_progress_select_own" on public.user_progress;
drop policy if exists "user_progress_insert_own" on public.user_progress;
drop policy if exists "user_progress_update_own" on public.user_progress;

create policy "user_progress_select_own"
  on public.user_progress
  for select
  to authenticated
  using (auth.uid() = user_id);

create policy "user_progress_insert_own"
  on public.user_progress
  for insert
  to authenticated
  with check (auth.uid() = user_id);

create policy "user_progress_update_own"
  on public.user_progress
  for update
  to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- CyberLab public profiles + leaderboard (v2.14.0).
-- Run this new section once in Supabase Dashboard -> SQL Editor.
-- Public fields only: no email, no VaultX, no secrets.
-- Anyone can read profiles for the leaderboard; a signed-in user can
-- insert/update only their own profile row.

create table if not exists public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  username text not null
    check (username ~ '^[A-Za-z][A-Za-z0-9_]{2,19}$'),
  display_name text not null default ''
    check (char_length(display_name) <= 40),
  avatar_emoji text not null default '🥷'
    check (char_length(avatar_emoji) between 1 and 8),
  avatar_color text not null default '#22c55e'
    check (avatar_color ~ '^#[0-9A-Fa-f]{6}$'),
  bio text not null default ''
    check (char_length(bio) <= 160),
  xp integer not null default 0 check (xp >= 0),
  level integer not null default 1 check (level between 1 and 50),
  progress_percent integer not null default 0
    check (progress_percent between 0 and 100),
  ctf_points integer not null default 0 check (ctf_points >= 0),
  badges_count integer not null default 0 check (badges_count >= 0),
  updated_at timestamptz not null default now()
);

create unique index if not exists profiles_username_lower_unique
  on public.profiles (lower(username));

create index if not exists profiles_leaderboard_idx
  on public.profiles (xp desc, ctf_points desc, progress_percent desc);

alter table public.profiles enable row level security;

grant select on public.profiles to anon, authenticated;
grant insert, update on public.profiles to authenticated;

drop policy if exists "profiles_select_public" on public.profiles;
drop policy if exists "profiles_insert_own" on public.profiles;
drop policy if exists "profiles_update_own" on public.profiles;

create policy "profiles_select_public"
  on public.profiles
  for select
  to anon, authenticated
  using (true);

create policy "profiles_insert_own"
  on public.profiles
  for insert
  to authenticated
  with check (auth.uid() = user_id);

create policy "profiles_update_own"
  on public.profiles
  for update
  to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
