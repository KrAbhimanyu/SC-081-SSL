create extension if not exists pgcrypto;

create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  plan text not null default 'free' check (plan in ('free', 'pro')),
  domain_limit integer not null default 5 check (domain_limit in (5, 50)),
  alert_email text,
  slack_webhook_url text,
  subscription_status text not null default 'inactive',
  payment_provider text check (payment_provider in ('dodo', 'razorpay')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.monitors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  domain text not null,
  client_label text not null default '',
  is_active boolean not null default true,
  ssl_valid_to timestamptz,
  ssl_days_left integer,
  ssl_issuer text,
  domain_expires_at timestamptz,
  domain_days_left integer,
  http_status integer,
  is_up boolean,
  last_error text,
  last_checked_at timestamptz,
  last_ssl_alert_threshold integer,
  last_domain_alert_threshold integer,
  last_downtime_alert_at timestamptz,
  created_at timestamptz not null default now(),
  unique (user_id, domain)
);

create table if not exists public.alert_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  domain_id uuid references public.monitors(id) on delete set null,
  monitor_id uuid references public.monitors(id) on delete set null,
  domain text not null,
  channel text not null,
  alert_type text not null,
  threshold integer,
  threshold_days integer,
  expiry_date date,
  status text not null,
  message text,
  error text,
  attempted_at timestamptz not null default now()
);

alter table public.profiles drop constraint if exists profiles_plan_check;
alter table public.profiles drop constraint if exists profiles_domain_limit_check;
update public.profiles
set plan = case when plan = 'free' then 'free' else 'pro' end,
    domain_limit = case when plan = 'free' then 5 else 50 end;
alter table public.profiles alter column plan set default 'free';
alter table public.profiles alter column domain_limit set default 5;
alter table public.profiles add constraint profiles_plan_check check (plan in ('free', 'pro'));
alter table public.profiles add constraint profiles_domain_limit_check check (domain_limit in (5, 50));

alter table public.alert_logs
  add column if not exists domain_id uuid references public.monitors(id) on delete set null;
alter table public.alert_logs add column if not exists threshold_days integer;
alter table public.alert_logs add column if not exists expiry_date date;
update public.alert_logs
set domain_id = coalesce(domain_id, monitor_id),
    threshold_days = coalesce(threshold_days, threshold)
where domain_id is null or threshold_days is null;

create table if not exists public.webhook_events (
  id bigint generated always as identity primary key,
  provider text not null check (provider in ('dodo', 'razorpay')),
  event_id text not null,
  received_at timestamptz not null default now(),
  unique (provider, event_id)
);

create index if not exists monitors_active_idx on public.monitors (is_active) where is_active = true;
create index if not exists monitors_user_idx on public.monitors (user_id);
create index if not exists alert_logs_user_time_idx on public.alert_logs (user_id, attempted_at desc);
create unique index if not exists alert_logs_dedup_idx
  on public.alert_logs (domain_id, alert_type, threshold_days, expiry_date, channel);

alter table public.profiles enable row level security;
alter table public.monitors enable row level security;
alter table public.alert_logs enable row level security;
alter table public.webhook_events enable row level security;

drop policy if exists "Users can read their profile" on public.profiles;
create policy "Users can read their profile" on public.profiles
  for select using (auth.uid() = user_id);

drop policy if exists "Users can read their monitors" on public.monitors;
create policy "Users can read their monitors" on public.monitors
  for select using (auth.uid() = user_id);
drop policy if exists "Users can create their monitors" on public.monitors;
create policy "Users can create their monitors" on public.monitors
  for insert with check (auth.uid() = user_id);
drop policy if exists "Users can update their monitors" on public.monitors;
create policy "Users can update their monitors" on public.monitors
  for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
drop policy if exists "Users can delete their monitors" on public.monitors;
create policy "Users can delete their monitors" on public.monitors
  for delete using (auth.uid() = user_id);

drop policy if exists "Users can read their alert logs" on public.alert_logs;
create policy "Users can read their alert logs" on public.alert_logs
  for select using (auth.uid() = user_id);

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (user_id, email)
  values (new.id, new.email)
  on conflict (user_id) do update set email = excluded.email;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.create_profile_for_new_user();

create or replace function public.enforce_monitor_domain_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  monitor_limit integer;
  monitor_count integer;
begin
  perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));
  select domain_limit into monitor_limit
  from public.profiles where user_id = new.user_id;
  if monitor_limit is null then
    raise exception 'Profile not found for monitor owner';
  end if;
  select count(*) into monitor_count
  from public.monitors where user_id = new.user_id;
  if monitor_count >= monitor_limit then
    raise exception 'Monitor limit reached (% domains)', monitor_limit
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists enforce_monitor_domain_limit on public.monitors;
create trigger enforce_monitor_domain_limit
  before insert on public.monitors
  for each row execute procedure public.enforce_monitor_domain_limit();

grant usage on schema public to anon, authenticated;
grant select on public.profiles to authenticated;
grant select, delete on public.monitors to authenticated;
grant insert (user_id, domain, client_label, is_active) on public.monitors to authenticated;
grant update (client_label, is_active) on public.monitors to authenticated;
grant select on public.alert_logs to authenticated;
