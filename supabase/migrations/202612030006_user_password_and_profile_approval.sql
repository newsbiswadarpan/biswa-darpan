-- Require newly created team accounts to change their temporary password.
alter table public.profiles
  add column if not exists must_change_password boolean not null default false;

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
