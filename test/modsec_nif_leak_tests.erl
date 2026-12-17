-module(modsec_nif_leak_tests).

-include_lib("eunit/include/eunit.hrl").

-define(CALLS, 50000).
-define(MAX_GROWTH_BYTES, 1024 * 1024).

checks_do_not_retain_memory_test_() ->
    {timeout, 300, fun checks_do_not_retain_memory/0}.

checks_do_not_retain_memory() ->
    Ctx = modsec_nif:create_ctx([<<"./test/00_modsecdefault.conf", 0>>]),
    Body = <<"{\"name\":\"foobar\"}">>,
    Headers = [
        {<<"Host">>, <<"localhost">>},
        {<<"Content-Type">>, <<"application/json">>},
        {<<"Content-Length">>, integer_to_binary(byte_size(Body))}
    ],
    Check = fun() ->
        {ok, _} = modsec_nif:check_request(Ctx, <<"POST", 0>>, <<"/foo", 0>>, Headers, Body),
        {ok, _} = modsec_nif:check_response(Ctx, Headers, Body),
        {error, _} = modsec_nif:check_request(
            Ctx, <<"POST", 0>>, <<"/foo", 0>>, [{<<"X-Bad">>, bad}], Body
        )
    end,
    repeat(Check, 1000),
    Before = system_memory(),
    repeat(Check, ?CALLS),
    Growth = system_memory() - Before,
    ?assert(Growth < ?MAX_GROWTH_BYTES, {growth_bytes, Growth}).

repeat(_Fun, 0) ->
    ok;
repeat(Fun, N) ->
    Fun(),
    repeat(Fun, N - 1).

system_memory() ->
    erlang:garbage_collect(),
    erlang:memory(system).
