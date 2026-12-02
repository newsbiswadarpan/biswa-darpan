-- Biswa Darpan: multiple photos per news article
create table if not exists public.news_images (
  id uuid primary key default gen_random_uuid(),
  news_id uuid not null references public.news(id) on delete cascade,
  image_url text not null,
  storage_path text,
  caption text,
  display_order integer not null default 0,
  created_at timestamptz not null default now()
);
create index if not exists news_images_news_order_idx
  on public.news_images(news_id, display_order, created_at);
alter table public.news_images enable row level security;

drop policy if exists "Public can view gallery photos of published news" on public.news_images;
create policy "Public can view gallery photos of published news"
on public.news_images for select to anon, authenticated
using (
  exists (
    select 1 from public.news n
    where n.id = news_images.news_id
      and n.status = 'published'
      and n.deleted_at is null
  )
);

drop policy if exists "Authors and editors can add gallery photos" on public.news_images;
create policy "Authors and editors can add gallery photos"
on public.news_images for insert to authenticated
with check (
  exists (
    select 1 from public.news n
    where n.id = news_images.news_id
      and n.deleted_at is null
      and (
        n.author_id = auth.uid()
        or exists (select 1 from public.profiles p where p.id = auth.uid() and p.role in ('admin','editor'))
      )
  )
);

drop policy if exists "Authors and editors can delete gallery photos" on public.news_images;
create policy "Authors and editors can delete gallery photos"
on public.news_images for delete to authenticated
using (
  exists (
    select 1 from public.news n
    where n.id = news_images.news_id
      and (
        n.author_id = auth.uid()
        or exists (select 1 from public.profiles p where p.id = auth.uid() and p.role in ('admin','editor'))
      )
  )
);

-- Explicit table privileges are required in addition to RLS policies.
grant select on table public.news_images to anon, authenticated;
grant insert, delete on table public.news_images to authenticated;
