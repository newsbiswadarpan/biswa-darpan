-- Allow Admin and Editor to view and edit every news row.
-- Existing role-based publishing and approval permissions are unchanged.
create policy "news_admin_editor_select_all"
on public.news
for select
to authenticated
using (
  exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and p.role in ('admin', 'editor')
  )
);

create policy "news_admin_editor_update_all"
on public.news
for update
to authenticated
using (
  exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and p.role in ('admin', 'editor')
  )
)
with check (
  exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and p.role in ('admin', 'editor')
  )
);
