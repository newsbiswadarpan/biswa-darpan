-- Add reporter byline storage.
alter table public.news
add column if not exists reporter_name text;

grant select on table public.news to anon, authenticated;

-- Admins can create news directly. Existing author-based insert policies
-- remain unchanged for Editors and Reporters.
drop policy if exists "news_admin_insert_any" on public.news;
create policy "news_admin_insert_any"
on public.news
for insert
to authenticated
with check (
  exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and p.role = 'admin'
  )
);
grant insert on table public.news to authenticated;
