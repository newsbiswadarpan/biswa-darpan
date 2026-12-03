-- Require newly created team accounts to change their temporary password.
alter table public.profiles
  add column if not exists must_change_password boolean not null default false,
  add column if not exists must_change_password_since timestamptz;

-- Each user can submit profile changes for Admin approval.
create table if not exists public.profile_change_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  requested_full_name text,
  requested_mobile_number text,
  requested_address text,
  requested_avatar_url text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reviewed_by uuid references public.profiles(id),
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists profile_change_requests_status_created_idx
  on public.profile_change_requests(status, created_at desc);

alter table public.profile_change_requests enable row level security;

drop policy if exists "users_submit_own_profile_change" on public.profile_change_requests;
create policy "users_submit_own_profile_change"
on public.profile_change_requests for insert to authenticated
with check (user_id = (select auth.uid()) and status = 'pending');

drop policy if exists "users_view_own_profile_change" on public.profile_change_requests;
create policy "users_view_own_profile_change"
on public.profile_change_requests for select to authenticated
using (
  user_id = (select auth.uid())
  or exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
);

drop policy if exists "admins_review_profile_changes" on public.profile_change_requests;
create policy "admins_review_profile_changes"
on public.profile_change_requests for update to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
)
with check (
  exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role = 'admin'
  )
);

grant select, insert, update on public.profile_change_requests to authenticated;
grant select, update on public.profiles to authenticated;


-- A user can clear only their own first-login password flag after changing it.
create or replace function public.complete_first_password_change()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles p
  set must_change_password = false,
      must_change_password_since = null
  where p.id = auth.uid()
    and p.must_change_password = true
    and exists (
      select 1 from auth.users u
      where u.id = p.id
        and u.updated_at > coalesce(p.must_change_password_since, p.created_at)
    );

  if not found then
    raise exception 'Password change could not be verified. Please update your password first.';
  end if;
end;
$$;
grant execute on function public.complete_first_password_change() to authenticated;

-- Profile change approval is performed atomically by this function.
create or replace function public.review_profile_change(p_request_id uuid, p_approve boolean)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  req public.profile_change_requests%rowtype;
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  ) then
    raise exception 'Only Admin can review profile changes';
  end if;

  select * into req
  from public.profile_change_requests
  where id = p_request_id and status = 'pending'
  for update;

  if not found then raise exception 'Pending request not found'; end if;

  if p_approve then
    update public.profiles
    set full_name = coalesce(req.requested_full_name, full_name),
        mobile_number = coalesce(req.requested_mobile_number, mobile_number),
        address = coalesce(req.requested_address, address),
        avatar_url = coalesce(req.requested_avatar_url, avatar_url)
    where id = req.user_id;
  end if;

  update public.profile_change_requests
  set status = case when p_approve then 'approved' else 'rejected' end,
      reviewed_by = auth.uid(),
      reviewed_at = now()
  where id = p_request_id;
end;
$$;
grant execute on function public.review_profile_change(uuid, boolean) to authenticated;

-- Let users upload only into their own UUID folder; Admins may upload for team members.
drop policy if exists "profile_photos_owner_or_admin_insert" on storage.objects;
create policy "profile_photos_owner_or_admin_insert"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'profile-photos'
  and (
    (storage.foldername(name))[1] = (select auth.uid())::text
    or exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'admin')
  )
);

drop policy if exists "profile_photos_owner_or_admin_update" on storage.objects;
create policy "profile_photos_owner_or_admin_update"
on storage.objects for update to authenticated
using (
  bucket_id = 'profile-photos'
  and (
    (storage.foldername(name))[1] = (select auth.uid())::text
    or exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'admin')
  )
)
with check (
  bucket_id = 'profile-photos'
  and (
    (storage.foldername(name))[1] = (select auth.uid())::text
    or exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'admin')
  )
);
