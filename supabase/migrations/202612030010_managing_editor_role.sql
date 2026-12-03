-- Biswa Darpan: separate Managing Editor (সম্পাদক) permissions.
-- This role can create/edit/review/publish news and publish to Facebook,
-- but cannot delete/restore news or access users, audit logs, or branding.

-- Newsroom content access. These policies are additive and do not grant
-- delete/restore privileges.
drop policy if exists "news_managing_editor_select_all" on public.news;
create policy "news_managing_editor_select_all"
on public.news for select to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) = 'managing_editor'
  )
);

drop policy if exists "news_managing_editor_insert_own" on public.news;
create policy "news_managing_editor_insert_own"
on public.news for insert to authenticated
with check (
  author_id = (select auth.uid())
  and exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) = 'managing_editor'
  )
);

drop policy if exists "news_managing_editor_update_all" on public.news;
create policy "news_managing_editor_update_all"
on public.news for update to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) = 'managing_editor'
  )
)
with check (
  exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) = 'managing_editor'
  )
);

-- Permit the new role to add/remove gallery assets for news it can manage.
drop policy if exists "Managing editors can add gallery photos" on public.news_images;
create policy "Managing editors can add gallery photos"
on public.news_images for insert to authenticated
with check (
  exists (
    select 1 from public.news n
    where n.id = news_images.news_id
      and n.deleted_at is null
      and exists (
        select 1 from public.profiles p
        where p.id = (select auth.uid())
          and lower(p.role) = 'managing_editor'
      )
  )
);

drop policy if exists "Managing editors can delete gallery photos" on public.news_images;
create policy "Managing editors can delete gallery photos"
on public.news_images for delete to authenticated
using (
  exists (
    select 1 from public.news n
    where n.id = news_images.news_id
      and exists (
        select 1 from public.profiles p
        where p.id = (select auth.uid())
          and lower(p.role) = 'managing_editor'
      )
  )
);

-- Facebook publication records are available to Admin, Editor, and সম্পাদক.
create or replace function public.is_newsroom_editor_or_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) in ('admin', 'editor', 'managing_editor')
  );
$$;

revoke all on function public.is_newsroom_editor_or_admin() from public;
grant execute on function public.is_newsroom_editor_or_admin() to authenticated;


-- Defense in depth: the role must not soft-delete, restore, or hard-delete
-- news through direct table writes or SECURITY DEFINER RPCs.
create or replace function public.prevent_managing_editor_news_deletion()
returns trigger
language plpgsql
security definer
set search_path = public
as $
begin
  if exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and lower(p.role) = 'managing_editor'
  ) then
    if tg_op = 'DELETE' then
      raise exception 'Managing Editor cannot delete news';
    end if;
    if old.deleted_at is distinct from new.deleted_at then
      raise exception 'Managing Editor cannot delete or restore news';
    end if;
  end if;

  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$$;

drop trigger if exists prevent_managing_editor_news_deletion on public.news;
create trigger prevent_managing_editor_news_deletion
before update of deleted_at or delete on public.news
for each row execute function public.prevent_managing_editor_news_deletion();

-- Activity log read policy, profile administration, trash access, and
-- website_settings write policies intentionally remain Admin-only.
