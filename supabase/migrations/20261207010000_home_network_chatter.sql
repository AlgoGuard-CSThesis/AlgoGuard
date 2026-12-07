-- Release 0.10: home-network chatter (spec 2026-12-07, section 4). The monitors store an alert the
-- chatter rule marked at severity Low with a description that starts 'Home network chatter:'
-- (services/home_chatter.py); nothing new is uploaded, so the ingest functions are unchanged and
-- alerts recorded before 0.10 stay as they were.
--
-- alert_incidents and set_incident_status gain p_chatter: null = every alert (the 0.8 and 0.9
-- behaviour, so an older client keeps working), false = no chatter, true = chatter only. The old
-- signatures are dropped so a call without p_chatter has exactly one function to resolve to. Both
-- still run as the caller (security invoker): row-level security decides what anyone sees or
-- changes, as before.
drop function public.alert_incidents(uuid,text,text,text,text,text,integer,integer);
drop function public.set_incident_status(uuid,text,text,text,text,text);

-- Alerts grouped into incidents: per (computer, remote address, direction), a gap of more than
-- ten minutes between two alerts starts a new incident. Alerts without a direction (recorded before
-- 0.8, or manual entries) are not grouped. With p_chatter set, the gaps are counted among the
-- chosen alerts only.
create function public.alert_incidents(p_node_id uuid,p_from text default null,
    p_to text default null,p_status text default null,p_type text default null,
    p_direction text default null,p_limit integer default 50,p_offset integer default 0,
    p_chatter boolean default null)
returns table(node_id uuid,address text,direction text,first_at text,last_at text,alerts bigint,
    open_alerts bigint,acknowledged_alerts bigint,types text[],port_count bigint,ports integer[],
    live boolean)
language plpgsql stable security invoker set search_path='' as $$
#variable_conflict use_column
begin
    if p_limit is null or p_limit not between 1 and 100
       or p_offset is null or p_offset not between 0 and 1000000
       or (p_from is not null and p_from !~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$')
       or (p_to is not null and p_to !~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$')
       or (p_status is not null and p_status not in ('Open','Acknowledged','Resolved'))
       or (p_direction is not null and p_direction not in ('incoming','outgoing'))
       or (p_type is not null and length(p_type)>40) then
        raise exception 'invalid incident query' using errcode='PT400';
    end if;
    return query
    with matched as (
        select a.node_id,
            case t.direction when 'incoming' then t.source_ip else t.destination_ip end as remote,
            t.direction as way,a.detected_at as stamp,a.alert_status as state,p.attack_type as kind,
            t.destination_port as port,t.dataset_source as origin
        from public.alert a
        join public.prediction p on p.prediction_id=a.prediction_id
        join public.network_traffic t on t.traffic_id=p.traffic_id
        where t.direction in ('incoming','outgoing')
          and (p_node_id is null or a.node_id=p_node_id)
          and (p_from is null or a.detected_at>=p_from)
          and (p_to is null or a.detected_at<=p_to)
          and (p_status is null or a.alert_status=p_status)
          and (p_type is null or p.attack_type=p_type)
          and (p_direction is null or t.direction=p_direction)
          and (p_chatter is null or (a.severity_level='Low' and starts_with(
              coalesce(a.description,''),'Home network chatter:'))=p_chatter)
    ), marked as (
        select m.*,
            case when lag(m.stamp) over w is null
                   or m.stamp::timestamp-(lag(m.stamp) over w)::timestamp>interval '10 minutes'
                 then 1 else 0 end as starts
        from matched m
        where m.remote is not null
        window w as (partition by m.node_id,m.remote,m.way order by m.stamp)
    ), numbered as (
        select k.*,sum(k.starts) over (partition by k.node_id,k.remote,k.way order by k.stamp
            rows between unbounded preceding and current row) as incident
        from marked k
    )
    select n.node_id,n.remote,n.way,min(n.stamp),max(n.stamp),count(*),
        count(*) filter (where n.state='Open'),
        count(*) filter (where n.state='Acknowledged'),
        coalesce(array_agg(distinct n.kind) filter (where n.kind is not null),'{}'::text[]),
        count(distinct n.port) filter (where n.way='incoming' and n.port>0),
        coalesce((array_agg(distinct n.port) filter (where n.way='incoming' and n.port>0))[1:20],
                 '{}'::integer[]),
        coalesce(bool_or(n.origin='live_capture'),false)
    from numbered n
    group by n.node_id,n.remote,n.way,n.incident
    order by max(n.stamp) desc,n.remote,n.way
    limit p_limit offset p_offset;
end
$$;

-- Review a whole incident at once, on a computer the caller may write; returns how many alerts
-- changed. With p_chatter set, only the chosen alerts change: "Acknowledge all" on an incident
-- never touches that address's folded chatter, and the folded group's buttons change only chatter.
-- Row-level security and the column grant on alert still apply.
create function public.set_incident_status(p_node_id uuid,p_address text,p_direction text,
    p_first text,p_last text,p_status text,p_chatter boolean default null)
returns integer language plpgsql security invoker set search_path='' as $$
declare
    changed integer;
begin
    if p_status is null or p_status not in ('Open','Acknowledged','Resolved')
       or p_direction is null or p_direction not in ('incoming','outgoing')
       or p_address is null or length(p_address) not between 2 and 64
       or coalesce(p_first,'') !~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$'
       or coalesce(p_last,'') !~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$'
       or p_first>p_last then
        raise exception 'invalid incident' using errcode='PT400';
    end if;
    if not private.can_write_node(p_node_id) then
        raise exception 'access denied' using errcode='PT403';
    end if;
    update public.alert a set alert_status=p_status
    from public.prediction p,public.network_traffic t
    where p.prediction_id=a.prediction_id and t.traffic_id=p.traffic_id
      and a.node_id=p_node_id and t.direction=p_direction
      and (case p_direction when 'incoming' then t.source_ip else t.destination_ip end)=p_address
      and a.detected_at between p_first and p_last
      and a.alert_status<>p_status
      and (p_chatter is null or (a.severity_level='Low' and starts_with(
          coalesce(a.description,''),'Home network chatter:'))=p_chatter);
    get diagnostics changed = row_count;
    return changed;
end
$$;

-- Lets a 0.10 client see that this database can split chatter from the other alerts; an older
-- database has no such function, so the client sends no p_chatter there and shows 0.9's pages.
create function public.home_chatter_supported() returns boolean
language sql stable security invoker set search_path='' as $$ select true $$;

revoke all on function public.alert_incidents(uuid,text,text,text,text,text,integer,integer,boolean),
    public.set_incident_status(uuid,text,text,text,text,text,boolean),
    public.home_chatter_supported() from public,anon;
grant execute on function public.alert_incidents(uuid,text,text,text,text,text,integer,integer,boolean),
    public.set_incident_status(uuid,text,text,text,text,text,boolean),
    public.home_chatter_supported() to authenticated;
