-- Release 0.8: which way each flow goes, seen from the PC that captured it (spec 2026-11-30,
-- sections 4.5, 5.1 and 6.1). Older clients send no direction and keep working; their rows have
-- none. The three functions below run as the caller (security invoker), so row-level security
-- decides what anyone sees or changes, exactly as for the tables themselves.
alter table public.network_traffic
    add column direction text,
    add constraint network_traffic_direction_valid
        check (direction in ('incoming','outgoing','passing'));

create or replace function private.normalize_flow(p_node uuid,p_profile bigint,e jsonb)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare
    traffic jsonb := e->'traffic';
    prediction jsonb := e->'prediction';
    alert jsonb := e->'alert';
    stamp timestamptz;
    legacy_stamp text;
    event_id uuid;
    capture bigint;
    model bigint;
    deployment bigint;
begin
    if e is null or jsonb_typeof(e)<>'object' or octet_length(e::text)>65536
       or e-array['event_uuid','event_time','capture_id','model_id','deployment_id',
                  'traffic','prediction','alert']<>'{}'::jsonb
       or jsonb_typeof(traffic) is distinct from 'object'
       or jsonb_typeof(prediction) is distinct from 'object'
       or traffic-array['source_ip','destination_ip','source_port','destination_port','protocol',
                         'packet_size','flags','dataset_source','feature_payload',
                         'direction']<>'{}'::jsonb
       or prediction-array['predicted_label','confidence_score','latency_ms','model_name',
                            'input_payload','attack_probability','attack_score_band',
                            'score_band_policy','attack_type','attack_type_guess_1',
                            'attack_type_p1','attack_type_guess_2','attack_type_p2',
                            'attack_type_policy']<>'{}'::jsonb then
        raise exception 'invalid flow' using errcode='PT400';
    end if;
    event_id := (e->>'event_uuid')::uuid;
    model := (e->>'model_id')::bigint;
    deployment := (e->>'deployment_id')::bigint;
    capture := (e->>'capture_id')::bigint;
    if event_id is null or model is null or model<=0 or deployment is null or deployment<=0
       or capture<=0 or coalesce(e->>'event_time','') !~
       '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$'
       or coalesce(prediction->>'predicted_label','') not in ('Normal','Attack') then
        raise exception 'invalid flow' using errcode='PT400';
    end if;
    if (traffic ? 'direction' and jsonb_typeof(traffic->'direction') not in ('string','null'))
       or coalesce(traffic->>'direction','incoming') not in ('incoming','outgoing','passing') then
        raise exception 'invalid flow values' using errcode='PT400';
    end if;
    stamp := (e->>'event_time')::timestamptz;
    legacy_stamp := to_char(stamp at time zone 'UTC','YYYY-MM-DD HH24:MI:SS');
    if (prediction->>'confidence_score')::double precision not between 0 and 100
       or (prediction->>'latency_ms')::double precision < 0
       or (prediction->>'latency_ms')::double precision >= 'Infinity'::double precision
       or (prediction->>'attack_probability')::double precision not between 0 and 1
       or (prediction->>'attack_type_p1')::double precision not between 0 and 1
       or (prediction->>'attack_type_p2')::double precision not between 0 and 1
       or (traffic->>'source_port')::int not between 0 and 65535
       or (traffic->>'destination_port')::int not between 0 and 65535
       or (traffic->>'packet_size')::bigint<0 then
        raise exception 'invalid flow values' using errcode='PT400';
    end if;
    if alert is not null and alert<>'null'::jsonb then
        if jsonb_typeof(alert)<>'object'
           or alert-array['severity_level','alert_status','description']<>'{}'::jsonb
           or length(coalesce(alert->>'description',''))>2000 then
            raise exception 'invalid alert' using errcode='PT400';
        end if;
        alert := jsonb_build_object('node_id',p_node,'owner_profile_id',p_profile,
            'severity_level',coalesce(alert->>'severity_level','High'),
            'alert_status',coalesce(alert->>'alert_status','Open'),
            'description',alert->>'description','detected_at',legacy_stamp);
    else alert := null;
    end if;
    return jsonb_build_object('event_uuid',event_id,'event_time',stamp,'capture_id',capture,
        'deployment_id',deployment,
        'traffic',jsonb_build_object('node_id',p_node,'owner_profile_id',p_profile,
            'capture_id',capture,'timestamp',legacy_stamp,'source_ip',traffic->>'source_ip',
            'destination_ip',traffic->>'destination_ip','source_port',(traffic->>'source_port')::int,
            'destination_port',(traffic->>'destination_port')::int,'protocol',traffic->>'protocol',
            'packet_size',(traffic->>'packet_size')::bigint,'flags',traffic->>'flags',
            'dataset_source',traffic->>'dataset_source','feature_payload',traffic->>'feature_payload',
            'direction',traffic->>'direction'),
        'prediction',jsonb_build_object('node_id',p_node,'owner_profile_id',p_profile,
            'model_id',model,'deployment_id',deployment,'model_name',prediction->>'model_name',
            'predicted_label',prediction->>'predicted_label',
            'confidence_score',(prediction->>'confidence_score')::double precision,
            'latency_ms',(prediction->>'latency_ms')::double precision,
            'prediction_timestamp',legacy_stamp,'alert_created',case when alert is null then 0 else 1 end,
            'input_payload',prediction->>'input_payload',
            'attack_probability',(prediction->>'attack_probability')::double precision,
            'attack_score_band',prediction->>'attack_score_band',
            'score_band_policy',prediction->>'score_band_policy',
            'attack_type',prediction->>'attack_type',
            'attack_type_guess_1',prediction->>'attack_type_guess_1',
            'attack_type_p1',(prediction->>'attack_type_p1')::double precision,
            'attack_type_guess_2',prediction->>'attack_type_guess_2',
            'attack_type_p2',(prediction->>'attack_type_p2')::double precision,
            'attack_type_policy',prediction->>'attack_type_policy'),'alert',alert);
exception when invalid_text_representation or numeric_value_out_of_range
    or datetime_field_overflow or invalid_datetime_format then
    raise exception 'invalid flow values' using errcode='PT400';
end
$$;

create or replace function public.store_flow_batch(p_node_id uuid,p_profile_id bigint,p_events jsonb)
returns jsonb language plpgsql security invoker set search_path='' set lock_timeout='3s' as $$
declare
    e jsonb;
    v jsonb;
    event_id uuid;
    fingerprint text;
    previous public.ingest_event;
    t public.network_traffic;
    p public.prediction;
    a public.alert;
    traffic bigint;
    prediction bigint;
    alert bigint;
    audit bigint;
    answer jsonb := '[]';
begin
    if p_profile_id is distinct from private.current_profile_id()
       or not private.can_write_node(p_node_id) then
        raise exception 'access denied' using errcode='PT403';
    end if;
    if p_events is null or jsonb_typeof(p_events)<>'array'
       or jsonb_array_length(p_events) not between 1 and 50 then
        raise exception 'batch must contain 1 to 50 events' using errcode='PT400';
    end if;
    -- Acquire UUID locks in deterministic order to avoid deadlocks across batches.
    for event_id in select distinct (item->>'event_uuid')::uuid
        from jsonb_array_elements(p_events) item order by 1 loop
        if event_id is null then raise exception 'invalid event UUID' using errcode='PT400'; end if;
        perform pg_advisory_xact_lock(hashtextextended(event_id::text,13579));
    end loop;
    for e in select value from jsonb_array_elements(p_events) loop
        v := private.normalize_flow(p_node_id,p_profile_id,e);
        event_id := (v->>'event_uuid')::uuid;
        fingerprint := encode(extensions.digest(jsonb_build_object('node_id',p_node_id,
            'profile_id',p_profile_id,'event',e)::text,'sha256'),'hex');
        select * into previous from public.ingest_event where event_uuid=event_id;
        if found then
            if previous.content_sha256<>fingerprint or previous.payload<>e
               or previous.node_id<>p_node_id or previous.owner_profile_id<>p_profile_id then
                raise exception 'event conflict' using errcode='PT409';
            end if;
            traffic := previous.traffic_id;
            prediction := previous.prediction_id;
            alert := previous.alert_id;
            audit := previous.audit_log_id;
        else
            t := jsonb_populate_record(null::public.network_traffic,v->'traffic');
            insert into public.network_traffic(node_id,owner_profile_id,capture_id,"timestamp",
                source_ip,destination_ip,source_port,destination_port,protocol,packet_size,flags,
                dataset_source,feature_payload,direction) values(t.node_id,t.owner_profile_id,
                t.capture_id,t."timestamp",t.source_ip,t.destination_ip,t.source_port,
                t.destination_port,t.protocol,t.packet_size,t.flags,t.dataset_source,
                t.feature_payload,t.direction)
                returning traffic_id into traffic;
            p := jsonb_populate_record(null::public.prediction,v->'prediction');
            insert into public.prediction(node_id,owner_profile_id,traffic_id,model_id,deployment_id,
                model_name,predicted_label,confidence_score,prediction_timestamp,latency_ms,
                alert_created,input_payload,attack_probability,attack_score_band,score_band_policy,
                attack_type,attack_type_guess_1,attack_type_p1,attack_type_guess_2,attack_type_p2,
                attack_type_policy)
                values(p.node_id,p.owner_profile_id,traffic,p.model_id,p.deployment_id,p.model_name,
                p.predicted_label,p.confidence_score,p.prediction_timestamp,p.latency_ms,
                p.alert_created,p.input_payload,p.attack_probability,p.attack_score_band,
                p.score_band_policy,p.attack_type,p.attack_type_guess_1,p.attack_type_p1,
                p.attack_type_guess_2,p.attack_type_p2,p.attack_type_policy)
                returning prediction_id into prediction;
            alert := null;
            if v->'alert'<>'null'::jsonb then
                a := jsonb_populate_record(null::public.alert,v->'alert');
                insert into public.alert(node_id,owner_profile_id,prediction_id,severity_level,
                    alert_status,detected_at,description) values(a.node_id,a.owner_profile_id,
                    prediction,a.severity_level,a.alert_status,a.detected_at,a.description)
                    returning alert_id into alert;
            end if;
            insert into public.system_log(node_id,profile_id,module,action,status,prediction_id,
                "timestamp") values(p_node_id,p_profile_id,'detection','flow_accepted','success',
                prediction,t."timestamp") returning log_id into audit;
            insert into public.ingest_event(event_uuid,node_id,owner_profile_id,capture_id,
                deployment_id,event_time,content_sha256,traffic_id,prediction_id,alert_id,payload,
                audit_log_id) values(event_id,p_node_id,p_profile_id,t.capture_id,p.deployment_id,
                (v->>'event_time')::timestamptz,fingerprint,traffic,prediction,alert,e,audit);
        end if;
        answer := answer || jsonb_build_array(jsonb_build_object('event_uuid',event_id,
            'traffic_id',traffic::text,'prediction_id',prediction::text,'alert_id',alert::text,
            'audit_log_id',audit::text,'replayed',previous.event_uuid is not null,
            'persistence','committed'));
        previous := null;
    end loop;
    return answer;
exception
    when unique_violation then raise exception 'event conflict' using errcode='PT409';
    when foreign_key_violation or check_violation or not_null_violation
        or invalid_text_representation or numeric_value_out_of_range then
        raise exception 'invalid flow reference or value' using errcode='PT400';
end
$$;

-- Alerts show which way their flow went, its ports and where it came from. New columns go last
-- and grants are kept.
create or replace view public.alert_detail with(security_invoker=true) as
select a.alert_id,a.node_id,a.owner_profile_id,a.prediction_id,a.severity_level,a.alert_status,
    a.detected_at,a.description,a.created_at,p.predicted_label,p.confidence_score,p.model_name,
    t.source_ip,t.destination_ip,p.attack_probability,p.attack_score_band,p.score_band_policy,
    p.attack_type,p.attack_type_guess_1,p.attack_type_p1,p.attack_type_guess_2,p.attack_type_p2,
    p.attack_type_policy,t.direction,t.source_port,t.destination_port,t.protocol,t.dataset_source
from public.alert a join public.prediction p on p.prediction_id=a.prediction_id
join public.network_traffic t on t.traffic_id=p.traffic_id;

-- One row per (computer, remote address): what that address did over the period. Addresses on
-- different computers are never merged: two homes can both have a 192.168.1.1.
create function public.address_summary(p_node_id uuid,p_since text default null,
    p_address text default null,p_order text default 'attacks',p_limit integer default 50,
    p_offset integer default 0)
returns table(node_id uuid,address text,flows bigint,incoming bigint,outgoing bigint,
    attacks bigint,alerts bigint,open_alerts bigint,first_seen text,last_seen text,
    types text[],ports integer[],port_count bigint,live boolean)
language plpgsql stable security invoker set search_path='' as $$
#variable_conflict use_column
begin
    if p_order is null or p_order not in ('attacks','recent')
       or p_limit is null or p_limit not between 1 and 100
       or p_offset is null or p_offset not between 0 and 1000000
       or (p_since is not null and p_since !~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$')
       or (p_address is not null and length(p_address)>64) then
        raise exception 'invalid address query' using errcode='PT400';
    end if;
    return query
    with seen as (
        select t.node_id,
            case t.direction when 'incoming' then t.source_ip else t.destination_ip end as remote,
            t.direction,t."timestamp" as stamp,t.destination_port,t.dataset_source,
            p.predicted_label,p.attack_type,a.alert_id,a.alert_status
        from public.network_traffic t
        join public.prediction p on p.traffic_id=t.traffic_id
        left join public.alert a on a.prediction_id=p.prediction_id
        where t.direction in ('incoming','outgoing')
          and (p_node_id is null or t.node_id=p_node_id)
          and (p_since is null or t."timestamp">=p_since)
    )
    select s.node_id,s.remote,count(*),
        count(*) filter (where s.direction='incoming'),
        count(*) filter (where s.direction='outgoing'),
        count(*) filter (where s.predicted_label='Attack'),
        count(s.alert_id),
        count(s.alert_id) filter (where s.alert_status='Open'),
        min(s.stamp),max(s.stamp),
        coalesce(array_agg(distinct s.attack_type) filter (where s.attack_type is not null),
                 '{}'::text[]),
        coalesce((array_agg(distinct s.destination_port)
                  filter (where s.direction='incoming' and s.destination_port>0))[1:20],
                 '{}'::integer[]),
        count(distinct s.destination_port)
            filter (where s.direction='incoming' and s.destination_port>0),
        coalesce(bool_or(s.dataset_source='live_capture'),false)
    from seen s
    where s.remote is not null and (p_address is null or s.remote=p_address)
    group by s.node_id,s.remote
    order by case when p_order='attacks' then count(*) filter (where s.predicted_label='Attack')
             end desc nulls last,
        max(s.stamp) desc,s.remote
    limit p_limit offset p_offset;
end
$$;

-- Alerts grouped into incidents: per (computer, remote address, direction), a gap of more than
-- ten minutes between two alerts starts a new incident. Alerts without a direction (recorded before
-- 0.8, or manual entries) are not grouped.
create function public.alert_incidents(p_node_id uuid,p_from text default null,
    p_to text default null,p_status text default null,p_type text default null,
    p_direction text default null,p_limit integer default 50,p_offset integer default 0)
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
-- changed. Row-level security and the column grant on alert still apply.
create function public.set_incident_status(p_node_id uuid,p_address text,p_direction text,
    p_first text,p_last text,p_status text)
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
      and a.alert_status<>p_status;
    get diagnostics changed = row_count;
    return changed;
end
$$;

revoke all on function public.address_summary(uuid,text,text,text,integer,integer),
    public.alert_incidents(uuid,text,text,text,text,text,integer,integer),
    public.set_incident_status(uuid,text,text,text,text,text) from public,anon;
grant execute on function public.address_summary(uuid,text,text,text,integer,integer),
    public.alert_incidents(uuid,text,text,text,text,text,integer,integer),
    public.set_incident_status(uuid,text,text,text,text,text) to authenticated;
