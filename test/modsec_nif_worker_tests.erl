-module(modsec_nif_worker_tests).

-include_lib("eunit/include/eunit.hrl").

check_test_() ->
    [
        fun check_request/0,
        fun check_response/0,
        {timeout, 60, fun waiting_checks_run_in_arrival_order/0},
        {timeout, 60, fun small_bodies_run_before_a_waiting_large_one/0}
    ].

check_request() ->
    {ok, Pid} = modsec_nif_worker:start_link(<<"./test/**/*.conf">>),
    ?assertMatch(
        {ok, []},
        modsec_nif_worker:check_request(
            Pid,
            <<"POST">>,
            <<"/foo/bar">>,
            [
                {<<"Content-Type">>, <<"application/json">>},
                {<<"Content-Length">>, <<"10">>},
                {<<"Host">>, <<"localhost">>},
                {<<"foo">>, <<"bar">>}
            ],
            <<"\"foobar\"">>
        )
    ),

    ?assertMatch(
        {error, [_ | _]},
        modsec_nif_worker:check_request(
            Pid,
            <<"POST">>,
            <<"/test/artists.php?artist=0+div+1+union%23foo*%2F*bar%0D%0Aselect%23foo%0D%0A1%2C2%2Ccurrent_user">>,
            [
                {<<"Content-Type">>, <<"text/plain">>},
                {<<"Content-Length">>, <<"5">>},
                {<<"Host">>, <<"localhost">>}
            ],
            <<"hello">>
        )
    ),
    Json =
        <<"{\"hello\":\"artist=0+div+1+union%23foo*%2F*bar%0D%0Aselect%23foo%0D%0A1%2C2%2Ccurrent_user\"}">>,
    ?assertMatch(
        {error, [_ | _]},
        modsec_nif_worker:check_request(
            Pid,
            <<"POST">>,
            <<"/foo/bar">>,
            [
                {
                    <<"Content-Type">>, <<"application/json">>
                },
                {<<"Content-Length">>, integer_to_binary(byte_size(Json))},
                {<<"Host">>, <<"localhost">>}
            ],
            Json
        )
    ).

check_response() ->
    {ok, Pid} = modsec_nif_worker:start_link(<<"./test/**/*.conf">>),
    ?assertMatch(
        {ok, []},
        modsec_nif_worker:check_response(Pid, [{<<"foo">>, <<"bar">>}], <<"foobar">>)
    ),
    ?assertMatch(
        {ok, []},
        modsec_nif_worker:check_response(
            Pid,
            [{<<"Content-Type">>, <<"application/json">>}],
            <<"{\"foo\":\"artist=0+div+1+union%23foo*%2F*bar%0D%0Aselect%23foo%0D%0A1%2C2%2Ccurrent_user\"}">>
        )
    ).

waiting_checks_run_in_arrival_order() ->
    ?assertEqual(
        [blocker, first, second, third],
        run_while_blocked([{first, small()}, {second, small()}, {third, small()}])
    ).

small_bodies_run_before_a_waiting_large_one() ->
    ?assertEqual(
        [blocker, s1, s2, large],
        run_while_blocked([{large, large()}, {s1, small()}, {s2, small()}])
    ),
    ?assertEqual(
        [blocker, s1, s2, s3, s4, large, s5],
        run_while_blocked([{large, large()} | [{S, small()} || S <- [s1, s2, s3, s4, s5]]])
    ).

small() -> <<"\"foobar\"">>.

large() -> <<"\"", (binary:copy(<<"a">>, 16384))/binary, "\"">>.

%% Starts a long check on a worker with one slot, then the given checks while it runs,
%% and returns the order in which all of them finished.
run_while_blocked(Checks) ->
    {ok, Pid} = modsec_nif_worker:start_link(<<"./test/**/*.conf">>, 1),
    Self = self(),
    Blocker = iolist_to_binary(
        ["[", lists:join(",", [["\"", integer_to_list(N), "\""] || N <- lists:seq(1, 20000)]), "]"]
    ),
    Check = fun({Tag, Body}) ->
        spawn_link(fun() ->
            {ok, _} = modsec_nif_worker:check_request(
                Pid,
                <<"POST">>,
                <<"/foo/bar">>,
                [
                    {<<"Content-Type">>, <<"application/json">>},
                    {<<"Content-Length">>, integer_to_binary(byte_size(Body))},
                    {<<"Host">>, <<"localhost">>}
                ],
                Body
            ),
            Self ! {done, Tag}
        end),
        timer:sleep(50)
    end,
    lists:foreach(Check, [{blocker, Blocker} | Checks]),
    [receive {done, Tag} -> Tag end || _ <- [blocker | Checks]].
