-- Release 0.9: AlgoGuard's port-scan check (spec 2026-12-06, section 2.3; DEF-52). A flow the
-- check calls a port scan is an Attack typed Reconnaissance with the policy port-scan-v1. The
-- type model runs only on the model's own Attack flows, so its two closest guesses are kept when
-- it gave them and are otherwise all empty: an estimate is never invented. The first two branches
-- are the release 0.7 check unchanged, so every older row and every 0.7 or 0.8 upload stays
-- valid. private.normalize_flow passes the policy through as it is; nothing else changes.
alter table public.prediction drop constraint prediction_attack_type_valid;
alter table public.prediction add constraint prediction_attack_type_valid check (
    (attack_type is null and attack_type_guess_1 is null and attack_type_p1 is null
        and attack_type_guess_2 is null and attack_type_p2 is null
        and attack_type_policy is null)
    or (attack_type is not null and attack_type_guess_1 is not null
        and attack_type_p1 is not null and attack_type_guess_2 is not null
        and attack_type_p2 is not null and attack_type_policy is not null
        and predicted_label='Attack' and attack_type_policy='attack-types-v1'
        and attack_type_guess_1 in ('Analysis','Backdoor','DoS','Exploits','Fuzzers','Generic',
            'Reconnaissance','Shellcode','Worms')
        and attack_type_guess_2 in ('Analysis','Backdoor','DoS','Exploits','Fuzzers','Generic',
            'Reconnaissance','Shellcode','Worms')
        and attack_type_guess_1<>attack_type_guess_2
        and attack_type_p2>=0 and attack_type_p2<=attack_type_p1 and attack_type_p1<=1
        and (attack_type=attack_type_guess_1 or attack_type='Unclear'))
    or (attack_type is not null and attack_type_policy is not null
        and predicted_label='Attack' and attack_type='Reconnaissance'
        and attack_type_policy='port-scan-v1'
        and ((attack_type_guess_1 is null and attack_type_p1 is null
              and attack_type_guess_2 is null and attack_type_p2 is null)
          or (attack_type_guess_1 is not null and attack_type_p1 is not null
              and attack_type_guess_2 is not null and attack_type_p2 is not null
              and attack_type_guess_1 in ('Analysis','Backdoor','DoS','Exploits','Fuzzers',
                  'Generic','Reconnaissance','Shellcode','Worms')
              and attack_type_guess_2 in ('Analysis','Backdoor','DoS','Exploits','Fuzzers',
                  'Generic','Reconnaissance','Shellcode','Worms')
              and attack_type_guess_1<>attack_type_guess_2
              and attack_type_p2>=0 and attack_type_p2<=attack_type_p1
              and attack_type_p1<=1))));

-- Lets a 0.9 client see that this database takes the port-scan type; an older database has no
-- such function, so the client sends the type model's own type there instead.
create function public.port_scan_policy_supported() returns boolean
language sql stable security invoker set search_path='' as $$ select true $$;

revoke all on function public.port_scan_policy_supported() from public,anon;
grant execute on function public.port_scan_policy_supported() to authenticated;
