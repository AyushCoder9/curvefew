-- Curvefew's database. Safe to run again.
--
-- The website connects as curvefew_app, which owns nothing and cannot skip row security. Company data can
-- only be reached after going through a "door": a function that checks who is asking and then sets the
-- company for that one transaction. With no door, every company table looks empty.

create schema if not exists auth;

create table if not exists auth.person (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 60),
  recovery bytea unique,
  created timestamptz not null default now()
);
create table if not exists auth.passkey (
  id text primary key,
  person uuid not null references auth.person on delete cascade,
  public_key bytea not null,
  counter bigint not null default 0,
  transports text[] not null default '{}',
  created timestamptz not null default now()
);
create index if not exists passkey_person on auth.passkey (person);
create table if not exists auth.github (
  id bigint primary key, -- GitHub's number for the account. We keep no GitHub name, address or token
  person uuid not null unique references auth.person on delete cascade,
  created timestamptz not null default now()
);
create table if not exists auth.session (
  hash bytea primary key,
  person uuid not null references auth.person on delete cascade,
  expires timestamptz not null,
  confirmed timestamptz not null default now()
);
create index if not exists session_person on auth.session (person);
create table if not exists auth.challenge (
  hash bytea primary key,
  challenge text not null,
  kind text not null,
  expires timestamptz not null
);
create table if not exists auth.nonce (
  key text not null,
  nonce text not null,
  expires timestamptz not null,
  primary key (key, nonce)
);
create table if not exists auth.hit (
  key text not null,
  slot bigint not null,
  n int not null default 1,
  primary key (key, slot)
);

create table if not exists org (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 60),
  created timestamptz not null default now()
);
create table if not exists member (
  org uuid not null references org on delete cascade,
  person uuid not null references auth.person on delete cascade,
  role text not null check (role in ('owner', 'member')),
  created timestamptz not null default now(),
  primary key (org, person)
);
create index if not exists member_person on member (person);
create table if not exists invite (
  hash bytea primary key,
  org uuid not null references org on delete cascade,
  made_by uuid not null references auth.person on delete cascade,
  expires timestamptz not null
);
create index if not exists invite_org on invite (org);
create table if not exists project (
  id uuid primary key default gen_random_uuid(),
  org uuid not null references org on delete cascade,
  name text not null check (length(name) between 1 and 60),
  repository text check (repository ~ '^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$'),
  created timestamptz not null default now(),
  unique (org, id)
);
create table if not exists pairing (
  hash bytea primary key,
  org uuid not null,
  project uuid not null,
  expires timestamptz not null,
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists pairing_project on pairing (org, project);
create table if not exists watcher (
  id uuid primary key default gen_random_uuid(),
  org uuid not null,
  project uuid not null,
  name text not null check (length(name) between 1 and 60),
  key text not null,
  ed25519 text not null,
  mldsa65 text not null,
  batch bigint not null default 0,
  created timestamptz not null default now(),
  last_seen timestamptz,
  revoked timestamptz,
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists watcher_project on watcher (org, project);
alter table watcher drop constraint if exists watcher_key_key;
create unique index if not exists watcher_one_key on watcher (key) where revoked is null;
create table if not exists client (
  org uuid not null,
  project uuid not null,
  hash text not null check (hash ~ '^[0-9a-f]{16}$'),
  name text not null check (length(name) <= 80),
  shape jsonb not null check (pg_column_size(shape) < 16384),
  partial boolean not null default false,
  first date not null,
  last date not null,
  primary key (project, hash),
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists client_org on client (org, project);
create table if not exists sighting (
  org uuid not null,
  project uuid not null,
  day date not null,
  hash text not null,
  who text not null default '' check (who ~ '^[0-9a-f]{0,18}$'),
  seen bigint not null check (seen >= 0),
  finished bigint not null check (finished >= 0),
  primary key (project, day, hash, who),
  foreign key (org, project) references project (org, id) on delete cascade,
  foreign key (project, hash) references client (project, hash) on delete cascade
);
create index if not exists sighting_client on sighting (project, hash);
create index if not exists sighting_org on sighting (org, project);
create table if not exists rehearsal (
  id uuid primary key default gen_random_uuid(),
  org uuid not null,
  project uuid not null,
  site text not null,
  server text not null,
  headline text not null,
  counts jsonb not null,
  rows jsonb not null,
  blocked boolean not null,
  source text not null,
  proof uuid,
  at timestamptz not null default now(),
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists rehearsal_project on rehearsal (org, project, at desc);
create table if not exists proof (
  id uuid primary key default gen_random_uuid(),
  org uuid not null,
  project uuid not null,
  name text not null,
  digest text not null check (digest ~ '^[0-9a-f]{64}$'),
  key text not null,
  record jsonb not null check (pg_column_size(record) < 1048576),
  at timestamptz not null default now(),
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists proof_project on proof (org, project, at desc);
create table if not exists curfew (
  id uuid primary key,
  org uuid not null,
  project uuid not null,
  watcher uuid not null references watcher on delete cascade,
  opened timestamptz not null default now(),
  ends timestamptz not null,
  heard timestamptz not null default now(),
  closed timestamptz,
  why text,
  known int not null default 0,
  tried int not null default 0,
  passed int not null default 0,
  failed int not null default 0,
  bet double precision not null default 1,
  stop_asked timestamptz,
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists curfew_project on curfew (org, project, opened desc);
create index if not exists curfew_watcher on curfew (watcher);
create table if not exists calendar (
  id uuid primary key default gen_random_uuid(),
  org uuid not null,
  project uuid not null,
  kind text not null check (kind in ('window', 'freeze')),
  starts timestamptz not null,
  ends timestamptz not null check (ends > starts),
  note text not null check (length(note) between 1 and 120),
  foreign key (org, project) references project (org, id) on delete cascade
);
create index if not exists calendar_project on calendar (org, project, ends);
create table if not exists audit (
  org uuid not null references org on delete cascade,
  n bigint not null,
  at timestamptz not null,
  who text not null,
  what text not null,
  prev bytea not null,
  hash bytea not null,
  primary key (org, n)
);

/* ---------- row security ---------- */

create or replace function here() returns uuid language sql stable as
$$ select nullif(current_setting('curvefew.org', true), '')::uuid $$;

do $$
declare t text;
begin
  if not exists (select from pg_roles where rolname = 'curvefew_app') then
    create role curvefew_app login nosuperuser nocreatedb nocreaterole nobypassrls noinherit;
  end if;
  foreach t in array array['member','invite','project','pairing','watcher','client','sighting','rehearsal','proof','curfew','calendar','audit'] loop
    execute format('alter table %I enable row level security', t);
    execute format('drop policy if exists mine on %I', t);
    execute format('create policy mine on %I using (org = (select here())) with check (org = (select here()))', t);
  end loop;
  alter table org enable row level security;
  drop policy if exists mine on org;
  create policy mine on org using (id = (select here())) with check (id = (select here()));
end $$;

/* ---------- doors ---------- */

create or replace function door(o uuid, w text) returns void language sql as
$$ select set_config('curvefew.org', o::text, true), set_config('curvefew.who', w, true); $$;

-- A signed-in person, for one project, or for their first project when none is named.
create or replace function enter_person(token bytea, wanted uuid default null)
returns table (person uuid, name text, org uuid, project uuid, role text, confirmed timestamptz)
language plpgsql security definer set search_path = public, auth, pg_temp as $$
begin
  select p.id, p.name, m.org, j.id, m.role, s.confirmed into person, name, org, project, role, confirmed
  from auth.session s
  join auth.person p on p.id = s.person
  join public.member m on m.person = p.id
  join public.project j on j.org = m.org
  where s.hash = token and s.expires > now() and (wanted is null or j.id = wanted)
  order by j.created limit 1;
  if org is null then return; end if;
  perform public.door(org, name);
  return next;
end $$;

-- What is needed to check a watcher's signature. Public keys only.
create or replace function watcher_key(k text) returns table (ed25519 text, mldsa65 text)
language sql stable security definer set search_path = public, pg_temp as
$$ select w.ed25519, w.mldsa65 from watcher w where w.key = k and w.revoked is null $$;

-- A watcher whose signatures were just checked. Each nonce works once.
create or replace function enter_watcher(k text, n text)
returns table (watcher uuid, org uuid, project uuid, batch bigint)
language plpgsql security definer set search_path = public, auth, pg_temp as $$
begin
  insert into auth.nonce values (k, n, now() + interval '15 minutes') on conflict do nothing;
  if not found then return; end if;
  update public.watcher w set last_seen = now() where w.key = k and w.revoked is null
  returning w.id, w.org, w.project, w.batch into watcher, org, project, batch;
  if org is null then return; end if;
  perform public.door(org, 'a watcher');
  return next;
end $$;

-- A GitHub check whose identity token was just checked.
create or replace function enter_repository(wanted uuid, repo text) returns uuid
language plpgsql security definer set search_path = public, pg_temp as $$
declare o uuid;
begin
  select p.org into o from project p where p.id = wanted and lower(p.repository) = lower(repo);
  if o is not null then perform door(o, 'GitHub check'); end if;
  return o;
end $$;

create or replace function pair_watcher(code bytea, label text, k text, ed text, pq text) returns uuid
language plpgsql security definer set search_path = public, pg_temp as $$
declare p pairing; made uuid;
begin
  delete from pairing where hash = code and expires > now() returning * into p;
  if p.org is null then return null; end if;
  -- The same machine may connect again, here or elsewhere. It signed the request, so it holds the key.
  update watcher set revoked = now() where key = k and revoked is null;
  insert into watcher (org, project, name, key, ed25519, mldsa65) values (p.org, p.project, label, k, ed, pq) returning id into made;
  perform door(p.org, label);
  perform note('connected the watcher ' || label);
  return made;
end $$;

create or replace function new_person(label text, rec bytea, inv bytea default null) returns uuid
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare who uuid; o uuid;
begin
  insert into auth.person (name, recovery) values (label, rec) returning id into who;
  if inv is not null then
    delete from invite where hash = inv and expires > now() returning org into o;
    if o is null then raise exception 'invite'; end if;
    insert into member (org, person, role) values (o, who, 'member');
  else
    insert into org (name) values (left(label, 50) || '’s team') returning id into o;
    insert into member (org, person, role) values (o, who, 'owner');
    insert into project (org, name) values (o, 'My first server');
  end if;
  perform door(o, label);
  perform note('joined');
  return who;
end $$;

create or replace function team() returns table (name text, role text)
language sql stable security definer set search_path = public, auth, pg_temp as
$$ select p.name, m.role from member m join auth.person p on p.id = m.person where m.org = here() order by m.created $$;

-- Each line holds the hash of the one before, so a changed or missing line shows.
create or replace function note(line text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare o uuid := here(); w text := coalesce(current_setting('curvefew.who', true), ''); p bytea; k bigint; t timestamptz := clock_timestamp();
begin
  if o is null then raise exception 'no door'; end if;
  perform pg_advisory_xact_lock(hashtextextended(o::text, 7));
  select a.n, a.hash into k, p from audit a where a.org = o order by a.n desc limit 1;
  k := coalesce(k, 0) + 1;
  p := coalesce(p, '\x00');
  insert into audit values (o, k, t, w, left(line, 300), p, sha256(p || convert_to(k || '|' || extract(epoch from t) || '|' || w || '|' || left(line, 300), 'UTF8')));
end $$;

create or replace function audit_ok() returns boolean language sql stable as $$
  select coalesce(bool_and(hash = sha256(prev || convert_to(n || '|' || extract(epoch from at) || '|' || who || '|' || what, 'UTF8'))
    and prev = coalesce(before, '\x00') and n = place), true)
  from (select *, lag(hash) over (order by n) before, row_number() over (order by n) place from audit where org = here()) x
$$;

-- Deletes the whole company and everything in it. Only an owner who confirmed it moments ago.
create or replace function delete_org(token bytea) returns boolean
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare o uuid := here(); people uuid[];
begin
  if not exists (select from auth.session s join member m on m.person = s.person
    where s.hash = token and m.org = o and m.role = 'owner' and s.confirmed > now() - interval '5 minutes') then return false; end if;
  select array_agg(m.person) into people from member m where m.org = o;
  delete from org where id = o;
  delete from auth.person p where p.id = any (people) and not exists (select from member m where m.person = p.id);
  return true;
end $$;

create or replace function sweep() returns void
language sql security definer set search_path = public, auth, pg_temp as $$
  delete from auth.session where expires < now();
  delete from auth.challenge where expires < now();
  delete from auth.nonce where expires < now();
  delete from auth.hit where slot < extract(epoch from now())::bigint / 60 - 60;
  delete from invite where expires < now();
  delete from pairing where expires < now();
  delete from calendar where ends < now() - interval '13 months';
  delete from sighting where day < now() - interval '13 months';
  update curfew set closed = heard, why = 'contact was lost' where closed is null and heard < now() - interval '5 minutes';
$$;

/* ---------- what the website may do ---------- */

revoke all on all functions in schema public from public;
revoke all on schema public from public;
grant usage on schema public, auth to curvefew_app;
grant select, insert, update, delete on auth.passkey, auth.session, auth.challenge, auth.hit to curvefew_app;
grant select, update on auth.person to curvefew_app;
grant select, insert on auth.github to curvefew_app;
grant select, update on org, project to curvefew_app;
grant insert, delete on project to curvefew_app;
grant select on member, watcher, audit to curvefew_app;
grant update (revoked, batch) on watcher to curvefew_app;
grant select, insert, delete on invite, pairing to curvefew_app;
grant select, insert, update, delete on client, sighting, rehearsal, curfew to curvefew_app;
grant select, insert, delete on calendar to curvefew_app;
grant select, insert on proof to curvefew_app;
grant execute on function here(), enter_person(bytea, uuid), watcher_key(text), enter_watcher(text, text),
  enter_repository(uuid, text), pair_watcher(bytea, text, text, text, text), new_person(text, bytea, bytea), note(text),
  audit_ok(), team(), delete_org(bytea), sweep() to curvefew_app;
