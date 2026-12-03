-- Biswa Darpan: unique staff ID and public QR verification
create sequence if not exists public.biswa_darpan_user_code_seq;

alter table public.profiles
  add column if not exists public_user_code text;

create or replace function public.assign_biswa_darpan_user_code()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.public_user_code is null or btrim(new.public_user_code) = '' then
    new.public_user_code := 'BD-' || lpad(nextval('public.biswa_darpan_user_code_seq')::text, 6, '0');
  end if;
  return new;
end;
$$;

drop trigger if exists trg_assign_biswa_darpan_user_code on public.profiles;
create trigger trg_assign_biswa_darpan_user_code
before insert or update of public_user_code on public.profiles
for each row execute function public.assign_biswa_darpan_user_code();

update public.profiles
set public_user_code = 'BD-' || lpad(nextval('public.biswa_darpan_user_code_seq')::text, 6, '0')
where public_user_code is null or btrim(public_user_code) = '';

create unique index if not exists profiles_public_user_code_uidx
on public.profiles(public_user_code);

create or replace function public.verify_biswa_darpan_user(p_user_code text)
returns table (
  verified boolean,
  public_user_code text,
  full_name text,
  role text
)
language sql
stable
security definer
set search_path = public
as $$
  select true, p.public_user_code, p.full_name, p.role::text
  from public.profiles p
  where upper(p.public_user_code) = upper(btrim(p_user_code))
  limit 1;
$$;

revoke all on function public.verify_biswa_darpan_user(text) from public;
grant execute on function public.verify_biswa_darpan_user(text) to anon, authenticated;
