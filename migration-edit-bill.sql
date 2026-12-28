-- Hisab full line-item bill edit: atomically replace all split rows of a
-- bill (ids in [stamp, stamp+1)) in one Postgres transaction.
-- Run in Supabase SQL Editor BEFORE deploying the Apps Script version that
-- adds edit_bill. Additive/idempotent; no rows changed by running this.
create or replace function public.replace_bill_rows(
  p_stamp bigint, p_payer text, p_rows jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_deleted integer;
  v_inserted integer;
begin
  if p_rows is null or jsonb_typeof(p_rows) <> 'array'
     or jsonb_array_length(p_rows) = 0 then
    raise exception 'invalid_rows';
  end if;
  if exists (select 1 from jsonb_array_elements(p_rows) r
             where floor((r->>'id')::numeric) <> p_stamp) then
    raise exception 'invalid_stamp';
  end if;
  -- Payer-only, checked inside the same transaction as the replace.
  if not exists (select 1 from public.expenses
                 where id >= p_stamp and id < p_stamp + 1) then
    raise exception 'not_found';
  end if;
  if exists (select 1 from public.expenses
             where id >= p_stamp and id < p_stamp + 1
               and payer <> p_payer) then
    raise exception 'forbidden';
  end if;

  delete from public.expenses
   where id >= p_stamp and id < p_stamp + 1;
  get diagnostics v_deleted = row_count;

  insert into public.expenses
    (id, date, description, amount, payer, beneficiary, category, grp,
     type, ts, currency, orig_amount, fx_rate, fx_source, fx_date, meta)
  select x.id, x.date, x.description, x.amount, x.payer, x.beneficiary,
         x.category, x.grp, x.type, x.ts, x.currency, x.orig_amount,
         x.fx_rate, x.fx_source, x.fx_date, x.meta
    from jsonb_to_recordset(p_rows) as x(
      id numeric, date text, description text, amount numeric,
      payer text, beneficiary text, category text, grp text, type text,
      ts text, currency text, orig_amount numeric, fx_rate numeric,
      fx_source text, fx_date text, meta jsonb);
  get diagnostics v_inserted = row_count;

  return jsonb_build_object('deleted', v_deleted, 'inserted', v_inserted);
end;
$$;

revoke all on function public.replace_bill_rows(bigint, text, jsonb)
  from public, anon, authenticated;
grant execute on function public.replace_bill_rows(bigint, text, jsonb)
  to service_role;
