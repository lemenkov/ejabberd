%%%-------------------------------------------------------------------
%%% File    : ejabberd_sasl_gssapi_cache.erl
%%% Purpose : Keytab and replay cache for SASL GSSAPI
%%%
%%% ejabberd, Copyright (C) 2002-2026   ProcessOne
%%%
%%% This program is free software; you can redistribute it and/or
%%% modify it under the terms of the GNU General Public License as
%%% published by the Free Software Foundation; either version 2 of the
%%% License, or (at your option) any later version.
%%%
%%% This program is distributed in the hope that it will be useful,
%%% but WITHOUT ANY WARRANTY; without even the implied warranty of
%%% MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
%%% General Public License for more details.
%%%
%%% You should have received a copy of the GNU General Public License
%%% along with this program; if not, write to the Free Software
%%% Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
%%% 02110-1301 USA.
%%%
%%%-------------------------------------------------------------------
-module(ejabberd_sasl_gssapi_cache).

-behaviour(gen_server).

-include("logger.hrl").
-include_lib("kernel/include/file.hrl").

-export([start_link/0, enabled/1, get_config/1, check_replay/1,
         check_replay/2,
         config_reloaded/0]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-ifdef(TEST).
-export([resolve_realm/4, has_service/4]).
-endif.

-define(KEYTAB_TABLE, ejabberd_sasl_gssapi_keytabs).
-define(REPLAY_TABLE, ejabberd_sasl_gssapi_replay).
-define(REPLAY_TTL, timer:minutes(10)).
-define(CLEANUP_INTERVAL, timer:minutes(1)).

-record(state, {}).

%%%===================================================================
%%% API
%%%===================================================================

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec enabled(binary()) -> boolean().
enabled(Host) ->
    try get_config(Host) of
        {ok, _} -> true;
        {error, _} -> false
    catch
        _:_ -> false
    end.

-spec get_config(binary()) ->
          {ok, #{keytab := [krb_mit_keytab:keytab_entry()],
                 realm := binary(),
                 service := binary(),
                 max_skew := non_neg_integer()}} |
          {error, term()}.
get_config(Host) ->
    gen_server:call(?MODULE, {get_config, Host}, 5000).

%% Called from the c2s process for every accepted AP-REQ. The table is
%% public so this does not serialize all authentications through the
%% gen_server.
-spec check_replay(term()) -> ok | duplicate.
check_replay(Key) ->
    check_replay(Key, ?REPLAY_TTL).

-spec check_replay(term(), non_neg_integer()) -> ok | duplicate.
check_replay(Key, TTL) ->
    Now = erlang:monotonic_time(millisecond),
    Expiry = Now + TTL,
    case ets:insert_new(?REPLAY_TABLE, {Key, Expiry}) of
        true ->
            ok;
        false ->
            case ets:lookup(?REPLAY_TABLE, Key) of
                [{Key, OldExpiry}] when OldExpiry < Now ->
                    ets:insert(?REPLAY_TABLE, {Key, Expiry}),
                    ok;
                _ ->
                    duplicate
            end
    end.

%% ejabberd_hooks callback. Runs in the config reloading process, so
%% hand the actual table write to the owner.
config_reloaded() ->
    gen_server:cast(?MODULE, config_reloaded).

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

init([]) ->
    ets:new(?KEYTAB_TABLE,
            [named_table, protected, set, {read_concurrency, true}]),
    ets:new(?REPLAY_TABLE,
            [named_table, public, set, {read_concurrency, true},
             {write_concurrency, true}]),
    ejabberd_hooks:add(config_reloaded, ?MODULE, config_reloaded, 50),
    case catch xmpp_sasl:register_mechanism(<<"GSSAPI">>,
                                            ejabberd_sasl_gssapi) of
        ok ->
            ok;
        {error, Reason} ->
            ?ERROR_MSG("Cannot register SASL GSSAPI mechanism: ~p", [Reason]);
        {'EXIT', {undef, _}} ->
            ?ERROR_MSG("Cannot register SASL GSSAPI mechanism: the xmpp "
                       "dependency lacks the SASL mechanism registry", []);
        {'EXIT', Reason} ->
            ?ERROR_MSG("Cannot register SASL GSSAPI mechanism: ~p", [Reason])
    end,
    erlang:send_after(?CLEANUP_INTERVAL, self(), cleanup),
    {ok, #state{}}.

handle_call({get_config, Host}, _From, State) ->
    {reply, build_config(Host), State};
handle_call(_Request, _From, State) ->
    {reply, {error, badarg}, State}.

handle_cast(config_reloaded, State) ->
    ets:delete_all_objects(?KEYTAB_TABLE),
    {noreply, State};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(cleanup, State) ->
    cleanup_replay(),
    erlang:send_after(?CLEANUP_INTERVAL, self(), cleanup),
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ejabberd_hooks:delete(config_reloaded, ?MODULE, config_reloaded, 50),
    catch xmpp_sasl:unregister_mechanism(<<"GSSAPI">>),
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%%%===================================================================
%%% Internal functions
%%%===================================================================

build_config(Host) ->
    case ejabberd_option:sasl_keytab(Host) of
        undefined ->
            {error, not_configured};
        Path0 ->
            Path = filename:absname(Path0),
            case load_keytab(Path) of
                {ok, KeyTab} ->
                    Service = ejabberd_option:sasl_gssapi_service(Host),
                    RealmOpt = ejabberd_option:sasl_realm(Host),
                    MaxSkew = ejabberd_option:sasl_gssapi_max_skew(Host),
                    case resolve_realm(RealmOpt, KeyTab, Service, Host) of
                        {ok, Realm} ->
                            case has_service(KeyTab, Service, Host, Realm) of
                                true ->
                                    {ok, #{keytab => KeyTab,
                                           realm => Realm,
                                           service => Service,
                                           max_skew => MaxSkew * 1000}};
                                false ->
                                    {error, no_service_principal}
                            end;
                        Error ->
                            Error
                    end;
                Error ->
                    Error
            end
    end.

load_keytab(Path) ->
    case file:read_file_info(Path) of
        {ok, #file_info{mtime = MTime, size = Size, mode = Mode}} ->
            check_keytab_permissions(Path, Mode),
            case ets:lookup(?KEYTAB_TABLE, Path) of
                [{Path, MTime, Size, KeyTab}] ->
                    {ok, KeyTab};
                _ ->
                    case krb_mit_keytab:file(Path) of
                        {ok, []} ->
                            {error, empty_keytab};
                        {ok, KeyTab} ->
                            ets:insert(?KEYTAB_TABLE,
                                       {Path, MTime, Size, KeyTab}),
                            {ok, KeyTab};
                        {error, Reason} ->
                            ?ERROR_MSG("Cannot parse Kerberos keytab ~ts: ~p",
                                       [Path, Reason]),
                            {error, {keytab, Reason}}
                    end
            end;
        {error, Reason} ->
            {error, {keytab_file, Reason}}
    end.

check_keytab_permissions(Path, Mode) ->
    case Mode band 8#077 of
        0 ->
            ok;
        _ ->
            ?WARNING_MSG("Kerberos keytab ~ts is readable by group or "
                         "others; restrict it to the ejabberd user",
                         [Path])
    end.

resolve_realm(undefined, KeyTab, Service, Host) ->
    S = to_list(Service),
    H = to_list(Host),
    Realms = lists:usort(
               [R || #{realm := R, principal := [KS, KH]} <- KeyTab,
                     KS =:= S, KH =:= H]),
    case Realms of
        [Realm] ->
            {ok, unicode:characters_to_binary(Realm)};
        [] ->
            {error, no_service_principal};
        _ ->
            {error, ambiguous_realm}
    end;
resolve_realm(Realm, _KeyTab, _Service, _Host) ->
    {ok, Realm}.

has_service(KeyTab, Service, Host, Realm) ->
    S = to_list(Service),
    H = to_list(Host),
    R = to_list(Realm),
    lists:any(
      fun(#{realm := KR, principal := [KS, KH]}) ->
              KR =:= R andalso KS =:= S andalso KH =:= H;
         (_) ->
              false
      end, KeyTab).

cleanup_replay() ->
    Now = erlang:monotonic_time(millisecond),
    ets:select_delete(?REPLAY_TABLE,
                      [{{'$1', '$2'}, [{'<', '$2', Now}], [true]}]),
    ok.

to_list(B) when is_binary(B) ->
    unicode:characters_to_list(B);
to_list(L) when is_list(L) ->
    L.

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

resolve_realm_test() ->
    KeyTab = [#{realm => "EXAMPLE.COM",
                principal => ["xmpp", "example.com"]}],
    ?assertEqual({ok, <<"EXAMPLE.COM">>},
                 resolve_realm(undefined, KeyTab, <<"xmpp">>,
                               <<"example.com">>)),
    ?assertEqual({ok, <<"OTHER.REALM">>},
                 resolve_realm(<<"OTHER.REALM">>, KeyTab, <<"xmpp">>,
                               <<"example.com">>)),
    ?assertEqual({error, no_service_principal},
                 resolve_realm(undefined, KeyTab, <<"host">>,
                               <<"example.com">>)).

has_service_test() ->
    KeyTab = [#{realm => "EXAMPLE.COM",
                principal => ["xmpp", "example.com"]}],
    ?assert(has_service(KeyTab, <<"xmpp">>, <<"example.com">>,
                        <<"EXAMPLE.COM">>)),
    ?assertNot(has_service(KeyTab, <<"host">>, <<"example.com">>,
                           <<"EXAMPLE.COM">>)),
    ?assertNot(has_service(KeyTab, <<"xmpp">>, <<"other.example">>,
                           <<"EXAMPLE.COM">>)).

replay_test() ->
    catch ets:delete(?REPLAY_TABLE),
    ets:new(?REPLAY_TABLE, [named_table, public, set]),
    try
        ?assertEqual(ok, check_replay({user, 1})),
        ?assertEqual(duplicate, check_replay({user, 1})),
        ?assertEqual(ok, check_replay({user, 2}))
    after
        ets:delete(?REPLAY_TABLE)
    end.

-endif.
