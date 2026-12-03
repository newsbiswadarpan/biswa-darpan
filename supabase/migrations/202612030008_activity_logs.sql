-- Biswa Darpan: Admin-visible newsroom activity audit log
create table if not exists public.activity_logs (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users(id) on delete set null,
  actor_name text,
  actor_role text,
  action text not null,
  entity_type text not null default 'system',
  entity_id text,
  description text not null,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.activity_logs enable row level security;

drop policy if exists "Users can add own activity logs" on public.activity_logs;
create policy "Users can add own activity logs"
on public.activity_logs for insert to authenticated
with check (user_id = auth.uid());

drop policy if exists "Admins can read all activity logs" on public.activity_logs;
create policy "Admins can read all activity logs"
on public.activity_logs for select to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'admin'
  )
);

create index if not exists activity_logs_created_at_idx
  on public.activity_logs (created_at desc);
create index if not exists activity_logs_user_id_created_at_idx
  on public.activity_logs (user_id, created_at desc);

-- Never trust client-supplied actor identity/name/role.
create or replace function public.set_activity_log_actor()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_profile public.profiles%rowtype;
begin
  if new.user_id is null then
    raise exception 'Activity log requires an actor';
  end if;
  if auth.uid() is not null and new.user_id is distinct from auth.uid() then
    raise exception 'Activity log must belong to the signed-in user';
  end if;

  select * into v_profile from public.profiles where id = new.user_id;
  new.actor_name := coalesce(v_profile.full_name, 'Unknown user');
  new.actor_role := coalesce(v_profile.role, 'unknown');
  new.created_at := now();
  return new;
end;
$$;

drop trigger if exists activity_logs_set_actor on public.activity_logs;
create trigger activity_logs_set_actor
before insert on public.activity_logs
for each row execute function public.set_activity_log_actor();

-- Automatically audit all newsroom article inserts, edits, status changes,
-- soft-deletes and restores. The trigger runs inside the database transaction.
create or replace function public.audit_news_activity()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor uuid;
  v_profile public.profiles%rowtype;
  v_action text;
  v_description text;
  v_news_id text;
  v_headline text;
  v_meta jsonb;
begin
  v_actor := auth.uid();
  if v_actor is null then
    if tg_op = 'INSERT' then
      v_actor := nullif(to_jsonb(new)->>'author_id','')::uuid;
    elsif tg_op = 'UPDATE' then
      v_actor := coalesce(
        nullif(to_jsonb(new)->>'updated_by','')::uuid,
        nullif(to_jsonb(new)->>'author_id','')::uuid
      );
    elsif tg_op = 'DELETE' then
      v_actor := nullif(to_jsonb(old)->>'author_id','')::uuid;
    end if;
  end if;

  select * into v_profile from public.profiles where id = v_actor;

  if tg_op = 'INSERT' then
    v_action := 'news_created';
    v_description := 'নতুন খবর তৈরি করেছেন';
    v_news_id := new.id::text;
    v_headline := coalesce(new.headline_bn, new.headline_en, 'Untitled');
    v_meta := jsonb_build_object('status',new.status);
  elsif tg_op = 'DELETE' then
    v_action := 'news_deleted';
    v_description := 'খবর মুছে দিয়েছেন';
    v_news_id := old.id::text;
    v_headline := coalesce(old.headline_bn, old.headline_en, 'Untitled');
    v_meta := jsonb_build_object('status',old.status);
  else
    v_news_id := new.id::text;
    v_headline := coalesce(new.headline_bn, new.headline_en, 'Untitled');
    if old.deleted_at is null and new.deleted_at is not null then
      v_action := 'news_soft_deleted';
      v_description := 'খবর Trash-এ পাঠিয়েছেন';
    elsif old.deleted_at is not null and new.deleted_at is null then
      v_action := 'news_restored';
      v_description := 'Trash থেকে খবর Restore করেছেন';
    elsif old.status is distinct from new.status then
      v_action := 'news_status_changed';
      v_description := 'খবরের Status পরিবর্তন করেছেন';
    else
      v_action := 'news_updated';
      v_description := 'খবর সম্পাদনা করেছেন';
    end if;
    v_meta := jsonb_build_object(
      'old_status',old.status,'new_status',new.status,
      'old_deleted_at',old.deleted_at,'new_deleted_at',new.deleted_at
    );
  end if;

  if v_actor is not null then
    insert into public.activity_logs
      (user_id,actor_name,actor_role,action,entity_type,entity_id,description,metadata)
    values
      (v_actor,coalesce(v_profile.full_name,'Unknown user'),
       coalesce(v_profile.role,'unknown'),v_action,'news',v_news_id,
       v_description||': '||v_headline,v_meta);
  end if;

  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$$;

drop trigger if exists news_activity_audit on public.news;
create trigger news_activity_audit
after insert or update or delete on public.news
for each row execute function public.audit_news_activity();

revoke all on public.activity_logs from anon, authenticated;\ngrant select on public.activity_logs to authenticated;
revoke insert, update, delete on public.activity_logs from authenticated;

-- Client-side event logging goes through this RPC. Actor identity is always
-- taken from auth.uid(), never from client-provided user/name/role fields.
create or replace function public.log_user_activity(
  p_action text,
  p_entity_type text default 'system',
  p_entity_id text default null,
  p_description text default '',
  p_metadata jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = public
as $
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if p_action not in (
    'login','logout','media_uploaded','facebook_published',
    'user_created','user_updated','user_deleted',
    'profile_change_requested','profile_request_reviewed','branding_updated'
  ) then
    raise exception 'Unsupported activity action';
  end if;
  insert into public.activity_logs
    (user_id,action,entity_type,entity_id,description,metadata)
  values
    (auth.uid(),p_action,coalesce(p_entity_type,'system'),
     p_entity_id,left(coalesce(p_description,''),1000),
     coalesce(p_metadata,'{}'::jsonb));
end;
$;

revoke all on function public.log_user_activity(text,text,text,text,jsonb) from public;
grant execute on function public.log_user_activity(text,text,text,text,jsonb) to authenticated;
