-- =====================================================================
-- Piccoli Stundenzettel – Datenbank-Schema (Supabase / PostgreSQL)
-- Im Supabase-Dashboard: SQL Editor -> New query -> alles einfügen -> Run
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- Profile (ein Eintrag pro Login) ----------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  full_name  text not null default '',
  role       text not null default 'worker' check (role in ('worker','admin')),
  approved   boolean not null default false,   -- Chef muss neue Mitarbeiter freischalten
  u18        boolean not null default false,   -- unter 18 (JArbSchG)
  created_at timestamptz not null default now()
);

-- ---------- Tageseinträge ----------
create table if not exists public.entries (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles(id) on delete cascade,
  work_date   date not null,
  start_time  time not null,
  end_time    time not null,
  break_min   integer not null default 0 check (break_min >= 0 and break_min <= 600),
  note        text not null default '',
  created_at  timestamptz not null default now(),   -- vom Server gesetzt
  updated_at  timestamptz not null default now(),   -- vom Server gesetzt
  unique (user_id, work_date)
);
create index if not exists entries_date_idx on public.entries (work_date);

-- ---------- Monatsfreigabe durch den Chef ----------
create table if not exists public.month_approvals (
  user_id     uuid not null references public.profiles(id) on delete cascade,
  month       date not null,                         -- immer der 1. des Monats
  approved_at timestamptz not null default now(),
  approved_by uuid references public.profiles(id),
  primary key (user_id, month)
);

-- ---------- Änderungsprotokoll (nicht veränderbar) ----------
create table if not exists public.entry_log (
  id         bigint generated always as identity primary key,
  entry_id   uuid,
  user_id    uuid,                 -- Mitarbeiter, dem der Eintrag gehört
  changed_by uuid,                 -- wer geändert hat
  action     text not null,        -- insert | update | delete
  old_data   jsonb,
  new_data   jsonb,
  changed_at timestamptz not null default now()
);

-- ---------- Hilfsfunktionen ----------
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles
                 where id = auth.uid() and role = 'admin' and approved);
$$;

create or replace function public.is_approved_worker() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles
                 where id = auth.uid() and approved);
$$;

-- ---------- Neues Profil automatisch bei Registrierung ----------
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, full_name)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''));
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- Schutz der Profilfelder ----------
-- Mitarbeiter dürfen nur Namen und U18-Haken ändern, nie Rolle/Freigabe.
create or replace function public.guard_profile() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() or auth.uid() is null then
    return new;                      -- Chef bzw. SQL-Editor darf alles
  end if;
  new.role     := old.role;
  new.approved := old.approved;
  return new;
end $$;

drop trigger if exists guard_profile_trg on public.profiles;
create trigger guard_profile_trg before update on public.profiles
  for each row execute function public.guard_profile();

-- ---------- Einträge: Zeitstempel, Sperren, Protokoll ----------
-- Wie viele Tage rückwirkend darf ein Mitarbeiter bearbeiten?
-- 0 = nur der heutige Tag. (Gesetzlich spätestens 7 Tage, § 17 MiLoG.)
-- Zum Ändern: Zahl unten ersetzen, in der App (src/rules.js) EDIT_WINDOW_DAYS gleich setzen.
create or replace function public.edit_window_days() returns integer
language sql immutable as $$ select 0 $$;

-- Regeln für Mitarbeiter:
--   * nur eigene Einträge
--   * nur für heute (bzw. die erlaubten Rückwirkungstage), nie in der Zukunft
--   * nicht mehr änderbar, wenn der Monat vom Chef freigegeben wurde
-- Der Chef darf immer ändern; jede Änderung wird protokolliert.
create or replace function public.guard_entry() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  d date;
  uid uuid;
  today date := (now() at time zone 'Europe/Berlin')::date;
begin
  if tg_op = 'DELETE' then d := old.work_date; uid := old.user_id;
  else d := new.work_date; uid := new.user_id; end if;

  if not public.is_admin() then
    if uid <> auth.uid() then
      raise exception 'Nur eigene Einträge erlaubt';
    end if;
    if d > today then
      raise exception 'Kein Eintrag in der Zukunft möglich';
    end if;
    if d < today - public.edit_window_days() then
      raise exception 'Eintrag ist gesperrt (nur der heutige Tag ist bearbeitbar). Bitte den Chef bitten.';
    end if;
    if tg_op = 'UPDATE' and new.work_date <> old.work_date then
      raise exception 'Datum kann nicht geändert werden';
    end if;
    if exists (select 1 from public.month_approvals
               where user_id = uid and month = date_trunc('month', d)::date) then
      raise exception 'Monat wurde bereits freigegeben';
    end if;
  end if;

  if tg_op = 'INSERT' then
    new.created_at := now(); new.updated_at := now();
    return new;
  elsif tg_op = 'UPDATE' then
    new.created_at := old.created_at; new.updated_at := now();
    return new;
  end if;
  return old;
end $$;

drop trigger if exists guard_entry_trg on public.entries;
create trigger guard_entry_trg before insert or update or delete on public.entries
  for each row execute function public.guard_entry();

create or replace function public.log_entry() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    insert into public.entry_log(entry_id,user_id,changed_by,action,new_data)
    values (new.id,new.user_id,auth.uid(),'insert',to_jsonb(new));
    return new;
  elsif tg_op = 'UPDATE' then
    insert into public.entry_log(entry_id,user_id,changed_by,action,old_data,new_data)
    values (new.id,new.user_id,auth.uid(),'update',to_jsonb(old),to_jsonb(new));
    return new;
  else
    insert into public.entry_log(entry_id,user_id,changed_by,action,old_data)
    values (old.id,old.user_id,auth.uid(),'delete',to_jsonb(old));
    return old;
  end if;
end $$;

drop trigger if exists log_entry_trg on public.entries;
create trigger log_entry_trg after insert or update or delete on public.entries
  for each row execute function public.log_entry();

-- ---------- Zeilenrechte (Row Level Security) ----------
alter table public.profiles        enable row level security;
alter table public.entries         enable row level security;
alter table public.month_approvals enable row level security;
alter table public.entry_log       enable row level security;

-- profiles
drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select
  using (id = auth.uid() or public.is_admin());
drop policy if exists profiles_update on public.profiles;
create policy profiles_update on public.profiles for update
  using (id = auth.uid() or public.is_admin())
  with check (id = auth.uid() or public.is_admin());

-- entries
drop policy if exists entries_select on public.entries;
create policy entries_select on public.entries for select
  using (user_id = auth.uid() or public.is_admin());
drop policy if exists entries_insert on public.entries;
create policy entries_insert on public.entries for insert
  with check ((user_id = auth.uid() and public.is_approved_worker()) or public.is_admin());
drop policy if exists entries_update on public.entries;
create policy entries_update on public.entries for update
  using ((user_id = auth.uid() and public.is_approved_worker()) or public.is_admin())
  with check ((user_id = auth.uid() and public.is_approved_worker()) or public.is_admin());
drop policy if exists entries_delete on public.entries;
create policy entries_delete on public.entries for delete
  using ((user_id = auth.uid() and public.is_approved_worker()) or public.is_admin());

-- month_approvals: lesen eigene/alle, schreiben nur Chef
drop policy if exists appr_select on public.month_approvals;
create policy appr_select on public.month_approvals for select
  using (user_id = auth.uid() or public.is_admin());
drop policy if exists appr_write on public.month_approvals;
create policy appr_write on public.month_approvals for all
  using (public.is_admin()) with check (public.is_admin());

-- entry_log: nur Chef darf lesen; niemand darf per API schreiben/ändern
drop policy if exists log_select on public.entry_log;
create policy log_select on public.entry_log for select
  using (public.is_admin());

revoke update, delete on public.entry_log from anon, authenticated;
revoke insert         on public.entry_log from anon, authenticated;

-- =====================================================================
-- NACH der eigenen Registrierung in der App: dich selbst zum Chef machen.
-- E-Mail unten ersetzen und diesen Block einzeln ausführen:
--
--   update public.profiles
--      set role = 'admin', approved = true
--    where id = (select id from auth.users where email = 'DEINE@EMAIL.DE');
-- =====================================================================
