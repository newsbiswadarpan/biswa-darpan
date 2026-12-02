-- Store the reporter/editor display name with each news article.
alter table public.news
add column if not exists reporter_name text;

-- Allow public readers to fetch the byline with published news.
grant select on table public.news to anon, authenticated;
