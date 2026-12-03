-- Biswa Darpan: Facebook publication tracking
-- Run this file in Supabase SQL Editor before deploying the Edge Function.

create table if not exists public.facebook_publications (
  id uuid primary key default gen_random_uuid(),
  news_id text not null unique,
  status text not null default 'processing'
    check (status in ('processing', 'posted', 'failed')),
  facebook_post_id text,
  error_message text,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  posted_at timestamptz
);

alter table public.facebook_publications enable row level security;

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
    where p.id = auth.uid()
      and lower(p.role) in ('admin', 'editor')
  );
$$;

revoke all on function public.is_newsroom_editor_or_admin() from public;
grant execute on function public.is_newsroom_editor_or_admin() to authenticated;

drop policy if exists "Newsroom editors can view Facebook publication records"
  on public.facebook_publications;
create policy "Newsroom editors can view Facebook publication records"
  on public.facebook_publications for select
  to authenticated
  using (public.is_newsroom_editor_or_admin());

drop policy if exists "Newsroom editors can create Facebook publication records"
  on public.facebook_publications;
create policy "Newsroom editors can create Facebook publication records"
  on public.facebook_publications for insert
  to authenticated
  with check (
    public.is_newsroom_editor_or_admin()
    and (created_by is null or created_by = auth.uid())
  );

drop policy if exists "Newsroom editors can update Facebook publication records"
  on public.facebook_publications;
create policy "Newsroom editors can update Facebook publication records"
  on public.facebook_publications for update
  to authenticated
  using (public.is_newsroom_editor_or_admin())
  with check (public.is_newsroom_editor_or_admin());

grant select, insert, update on public.facebook_publications to authenticated;
