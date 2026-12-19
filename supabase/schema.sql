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

-- CyberLab security hardening v2.15.0.
-- Run this new section once in Supabase Dashboard -> SQL Editor.
-- It removes direct client writes to leaderboard stats. Identity fields
-- stay editable by their owner; xp/level/progress/ctf/badges are only
-- written by refresh_my_profile_stats(), which recomputes them from the
-- caller's synced progress with canonical-content caps.

alter table public.profiles
  add column if not exists stats_updated_at timestamptz;

do $$
begin
  if not exists (select 1 from pg_constraint
      where conname = 'profiles_username_not_reserved') then
    alter table public.profiles add constraint profiles_username_not_reserved
      check (lower(username) not in (
        'admin','administrator','cyberlab','ibrahim','rafai','support',
        'moderator','official','system','root','security','help','team'));
  end if;
  if not exists (select 1 from pg_constraint
      where conname = 'profiles_public_text_safe') then
    alter table public.profiles add constraint profiles_public_text_safe
      check (
        display_name !~ '[[:cntrl:]]' and bio !~ '[[:cntrl:]]'
        and display_name !~* '(https?://|www\.|javascript:|data:text/html)'
        and bio !~* '(https?://|www\.|javascript:|data:text/html)');
  end if;
  if not exists (select 1 from pg_constraint
      where conname = 'profiles_avatar_allowlist') then
    alter table public.profiles add constraint profiles_avatar_allowlist
      check (avatar_emoji in ('🥷','💀','🐧','🛡️','⚡','🔥','🎯','👾',
                              '🤖','🦊','🐺','🦅')
        and avatar_color in ('#22c55e','#38bdf8','#a78bfa','#f43f5e',
                             '#f59e0b','#2dd4bf','#e879f9','#facc15'));
  end if;
  if not exists (select 1 from pg_constraint
      where conname = 'profiles_stats_caps') then
    alter table public.profiles add constraint profiles_stats_caps
      check (xp between 0 and 12810 and ctf_points between 0 and 1625
        and badges_count between 0 and 17);
  end if;
  if not exists (select 1 from pg_constraint
      where conname = 'user_progress_payload_guard') then
    alter table public.user_progress
      add constraint user_progress_payload_guard
      check (jsonb_typeof(data) = 'object'
        and pg_column_size(data) <= 2097152
        and (not (data ? 'machines')
          or (jsonb_typeof(data -> 'machines') = 'array'
              and jsonb_array_length(data -> 'machines') <= 100)));
  end if;
end $$;

-- Column-level privileges: clients may write identity only, never stats.
revoke insert, update on public.profiles from authenticated;
grant insert (user_id, username, display_name, avatar_emoji,
              avatar_color, bio)
  on public.profiles to authenticated;
-- user_id is included because PostgREST merge-duplicates upsert SETs
-- every supplied column; RLS still requires auth.uid() = user_id, so a
-- user cannot move the row to another account or write stats columns.
grant update (user_id, username, display_name, avatar_emoji,
              avatar_color, bio)
  on public.profiles to authenticated;

create or replace function public.refresh_my_profile_stats()
returns setof public.profiles
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_payload jsonb;
  v_done integer := 0;
  v_completed integer := 0;
  v_linux_done integer := 0;
  v_famous_done integer := 0;
  v_defense_done integer := 0;
  v_ccna_done integer := 0;
  v_msf_done integer := 0;
  v_machine_count integer := 0;
  v_ctf_points integer := 0;
  v_solved integer := 0;
  v_badges integer := 0;
  v_xp integer := 0;
  v_level integer := 1;
  v_progress integer := 0;
  v_last timestamptz;
begin
  if v_uid is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;

  select stats_updated_at into v_last
    from public.profiles where user_id = v_uid;
  if not found then
    return;
  end if;
  if v_last is not null and v_last > now() - interval '2 seconds' then
    return query select * from public.profiles where user_id = v_uid;
    return;
  end if;

  select data into v_payload
    from public.user_progress where user_id = v_uid;
  if v_payload is null then
    v_payload := '{}'::jsonb;
  end if;
  if jsonb_typeof(v_payload) <> 'object'
      or pg_column_size(v_payload) > 2097152 then
    raise exception 'invalid progress payload' using errcode = '22023';
  end if;

  with caps(id, cap) as (
    values ('linux',203),('famous',168),('ctf',8),('defense',68),
           ('tools',8),('ccna',74),('msf',87),('burp',93)
  ),
  machines as (
    select left(coalesce(m ->> 'id',''), 80) as id, m
    from jsonb_array_elements(
      case when jsonb_typeof(v_payload -> 'machines') = 'array'
           then v_payload -> 'machines' else '[]'::jsonb end
    ) with ordinality as t(m, ord)
    where ord <= 100 and jsonb_typeof(m) = 'object'
  ),
  per_machine as (
    select id,
      count(distinct coalesce(s ->> 'playbook','') || chr(1) ||
                     coalesce(s ->> 'title',''))
        filter (where (s ->> 'done') = 'true') as done
    from machines
    left join lateral jsonb_array_elements(
      case when jsonb_typeof(m -> 'steps') = 'array'
           then m -> 'steps' else '[]'::jsonb end
    ) with ordinality as st(s, sord) on sord <= 500
    group by id
  ),
  grouped as (
    select id, max(done) as done from per_machine group by id
  )
  select
    coalesce(sum(case when c.cap is not null
                      then least(g.done, c.cap) else 0 end), 0)
      + least(coalesce(sum(case when c.cap is null
                                then least(g.done, 72) else 0 end), 0), 72),
    coalesce(count(*) filter (
      where (c.cap is not null and g.done >= c.cap)), 0)
      + case when bool_or(c.cap is null and g.done >= 72)
             then 1 else 0 end,
    coalesce(max(case when g.id = 'linux'
                      then least(g.done, 203) else 0 end), 0),
    coalesce(max(case when g.id = 'famous'
                      then least(g.done, 168) else 0 end), 0),
    coalesce(max(case when g.id = 'defense'
                      then least(g.done, 68) else 0 end), 0),
    coalesce(max(case when g.id = 'ccna'
                      then least(g.done, 74) else 0 end), 0),
    coalesce(max(case when g.id = 'msf'
                      then least(g.done, 87) else 0 end), 0),
    count(distinct g.id)
  into v_done, v_completed, v_linux_done, v_famous_done,
       v_defense_done, v_ccna_done, v_msf_done, v_machine_count
  from grouped g left join caps c on c.id = g.id;

  with points(id, pts) as (
    values ('b64',50),('hex',50),('rot13',75),('caesar',100),
      ('reverse',50),('url',75),('binary',100),('md5',100),
      ('linux1',50),('linux2',75),('linux3',75),('passwd',50),
      ('shadow',100),('sudo',50),('nmap1',100),('samba',100),
      ('ssh',50),('dns',50),('http',50),('morse',125),('jwt',150)
  ),
  solved as (
    select distinct value as id
    from jsonb_array_elements_text(
      case when jsonb_typeof(v_payload #> '{settings,ctfSolved}') = 'array'
           then v_payload #> '{settings,ctfSolved}' else '[]'::jsonb end)
  )
  select coalesce(sum(p.pts), 0), count(p.id)
    into v_ctf_points, v_solved
    from solved s join points p on p.id = s.id;

  v_badges :=
    (v_done >= 1)::integer + (v_done >= 25)::integer +
    (v_done >= 50)::integer + (v_done >= 100)::integer +
    (v_done >= 250)::integer + (v_completed >= 1)::integer +
    (v_linux_done >= 102)::integer + (v_famous_done >= 168)::integer +
    (v_defense_done >= 68)::integer + (v_ccna_done >= 74)::integer +
    (v_msf_done >= 87)::integer + (v_solved >= 1)::integer +
    (v_ctf_points >= 500)::integer + (v_ctf_points >= 1000)::integer +
    (v_solved >= 21)::integer + (v_machine_count >= 5)::integer;
  -- The 17th local badge (creating VaultX) is intentionally not counted
  -- server-side: the vault never leaves the device, so it is unverifiable.

  v_xp := v_done * 10 + v_completed * 100 + v_ctf_points * 2
          + v_badges * 50;
  v_progress := least(100, round(v_done * 100.0 / 781)::integer);

  update public.profiles p set
    xp = greatest(p.xp, least(v_xp, 12810)),
    level = least(50, floor(sqrt(greatest(p.xp, least(v_xp, 12810))
                                 / 100.0))::integer + 1),
    progress_percent = greatest(p.progress_percent, v_progress),
    ctf_points = greatest(p.ctf_points, least(v_ctf_points, 1625)),
    badges_count = greatest(p.badges_count, least(v_badges, 17)),
    stats_updated_at = now(),
    updated_at = now()
  where p.user_id = v_uid;

  return query select * from public.profiles where user_id = v_uid;
end;
$$;

revoke execute on function public.refresh_my_profile_stats()
  from public, anon;
grant execute on function public.refresh_my_profile_stats()
  to authenticated;
