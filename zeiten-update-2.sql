-- =====================================================================
-- Piccoli Zeiten – Update 2: Mitarbeiter löschen (nur Chef)
-- Im Supabase SQL Editor einfügen und Run drücken. Mehrfach ausführbar.
-- =====================================================================
create or replace function public.delete_worker(uid uuid) returns void
language plpgsql security definer set search_path = public, auth as $$
begin
  if not public.is_admin() then raise exception 'Nur der Chef darf löschen'; end if;
  if uid = auth.uid() then raise exception 'Das eigene Konto kann nicht gelöscht werden'; end if;
  if exists (select 1 from public.profiles where id = uid and role = 'admin') then
    raise exception 'Ein Chef-Konto kann nicht gelöscht werden';
  end if;
  delete from auth.users where id = uid;            -- löscht Profil, Einträge, Unterschriften (cascade)
  delete from public.entry_log where user_id = uid; -- Protokoll dieser Person ebenfalls entfernen
end $$;
revoke all on function public.delete_worker(uuid) from public, anon;
grant execute on function public.delete_worker(uuid) to authenticated;
