-- FBA stock calculator: Supabase setup
-- Supabase > SQL Editor માં આખું paste કરી "Run" દબાવો.
-- PIN પેજ પહેલી વાર ખોલો ત્યારે જે લખશો તે સેટ થશે (ફક્ત એકવાર).

create table if not exists public.fba_store (
  kind text not null,
  id text not null,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  primary key (kind, id)
);

create table if not exists public.fba_config (
  only_one boolean primary key default true check (only_one),
  pin_hash text not null
);

-- સીધો વપરાશ બંધ: ડેટા ફક્ત PIN વાળા functions થી જ ખૂલે
alter table public.fba_store enable row level security;
alter table public.fba_config enable row level security;
revoke all on public.fba_store from anon, authenticated;
revoke all on public.fba_config from anon, authenticated;

create or replace function public.fba_check(p_pin text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from fba_config) then
    raise exception 'no pin set';
  end if;
  if not exists (select 1 from fba_config
                 where pin_hash = encode(sha256(convert_to(coalesce(p_pin,''), 'UTF8')), 'hex')) then
    raise exception 'wrong pin';
  end if;
end $$;

create or replace function public.fba_load(p_pin text)
returns table(kind text, id text, data jsonb)
language plpgsql security definer set search_path = public as $$
begin
  perform fba_check(p_pin);
  return query select s.kind, s.id, s.data from fba_store s;
end $$;

create or replace function public.fba_save(p_pin text, p_kind text, p_id text, p_data jsonb)
returns void
language plpgsql security definer set search_path = public as $$
begin
  perform fba_check(p_pin);
  if p_kind not in ('codes','skus','parties','settings') then
    raise exception 'bad kind';
  end if;
  insert into fba_store(kind, id, data, updated_at) values (p_kind, p_id, p_data, now())
  on conflict (kind, id) do update set data = excluded.data, updated_at = now();
end $$;

revoke all on function public.fba_check(text) from public, anon, authenticated;
grant execute on function public.fba_load(text) to anon, authenticated;
grant execute on function public.fba_save(text, text, text, jsonb) to anon, authenticated;

-- પહેલો PIN: ફક્ત ત્યારે જ ચાલે જ્યારે હજી કોઈ PIN ન હોય
create or replace function public.fba_setup(p_pin text) returns text
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from fba_config) then
    raise exception 'pin already set';
  end if;
  if length(coalesce(p_pin,'')) < 4 then
    raise exception 'pin too short';
  end if;
  insert into fba_config(only_one, pin_hash)
  values (true, encode(sha256(convert_to(p_pin, 'UTF8')), 'hex'));
  return 'ok';
end $$;
grant execute on function public.fba_setup(text) to anon, authenticated;

-- PIN ભૂલી જાઓ તો અહીંથી બદલો ('NAVO_PIN' ની જગ્યાએ લખી ફક્ત આ 3 લાઇન Run કરો):
-- insert into public.fba_config(only_one, pin_hash)
-- values (true, encode(sha256(convert_to('NAVO_PIN', 'UTF8')), 'hex'))
-- on conflict (only_one) do update set pin_hash = excluded.pin_hash;
