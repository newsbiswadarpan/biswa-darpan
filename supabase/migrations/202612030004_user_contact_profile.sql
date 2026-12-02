-- Add contact and photo fields to every newsroom profile.
alter table public.profiles
  add column if not exists mobile_number text,
  add column if not exists address text,
  add column if not exists avatar_url text;

-- Public profile-photo bucket; only Admins may upload photos for team members.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('profile-photos', 'profile-photos', true, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set
  public = excluded.public,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "profile_photos_admin_insert" on storage.objects;
create policy "profile_photos_admin_insert"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'profile-photos'
  and exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
);

drop policy if exists "profile_photos_admin_update" on storage.objects;
create policy "profile_photos_admin_update"
on storage.objects for update to authenticated
using (
  bucket_id = 'profile-photos'
  and exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
)
with check (
  bucket_id = 'profile-photos'
  and exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
);

grant select, update on table public.profiles to authenticated;
