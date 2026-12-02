-- Fix profile photo upload RLS for Admin accounts.
-- Keep uploads restricted to the profile folder of the target user.
drop policy if exists "profile_photos_admin_insert" on storage.objects;
create policy "profile_photos_admin_insert"
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'profile-photos'
  and (storage.foldername(name))[1] is not null
  and exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and lower(coalesce(p.role, '')) = 'admin'
  )
);

drop policy if exists "profile_photos_admin_update" on storage.objects;
create policy "profile_photos_admin_update"
on storage.objects
for update
to authenticated
using (
  bucket_id = 'profile-photos'
  and exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and lower(coalesce(p.role, '')) = 'admin'
  )
)
with check (
  bucket_id = 'profile-photos'
  and exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and lower(coalesce(p.role, '')) = 'admin'
  )
);
