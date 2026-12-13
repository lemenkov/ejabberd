%%%-------------------------------------------------------------------
%%% File    : ejabberd_sasl_gssapi.erl
%%% Purpose : SASL GSSAPI (RFC 4752) mechanism backed by kerlberos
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
-module(ejabberd_sasl_gssapi).

-behaviour(xmpp_sasl).

-include("logger.hrl").
-include_lib("kerlberos/include/KRB5.hrl").

-export([mech_new/7, mech_step/2, format_error/1]).

-ifdef(TEST).
-export([parse_authzid/2, check_names/5, test_state/1]).
-endif.

-define(MAX_TOKEN_SIZE, 65536).

-record(state, {
          host :: binary(),
          realm :: binary() | undefined,
          service :: binary() | undefined,
          gss_opts :: map() | undefined,
          gss :: term() | undefined,
          stage = initial :: initial | continue | ap_rep | sec_layer,
          user_exists_fun :: fun((binary(), binary()) -> boolean()) | undefined,
          error :: term() | undefined
         }).

%%%===================================================================
%%% xmpp_sasl callbacks
%%%===================================================================

mech_new(_Mech, _ChannelBindings, _PlusDisabled, _Mechs, _UAId, Host,
         _Callbacks) ->
    case safe_get_config(Host) of
        {ok, #{keytab := KeyTab, realm := Realm, service := Service,
               max_skew := MaxSkew}} ->
            Opts = #{keytab => KeyTab,
                     chan_bindings => <<0:128>>,
                     mutual_auth => true,
                     sequence => true,
                     replay_detect => true,
                     confidentiality => true,
                     integrity => true,
                     max_skew => MaxSkew,
                     replay_check =>
                         fun(Key) ->
                             ejabberd_sasl_gssapi_cache:check_replay(
                               Key, MaxSkew * 2)
                         end},
            #state{host = Host, realm = Realm, service = Service,
                   gss_opts = Opts,
                   user_exists_fun = fun ejabberd_auth:user_exists/2};
        {error, Reason} ->
            ?DEBUG("SASL GSSAPI is not available for ~ts: ~p", [Host, Reason]),
            #state{host = Host, error = Reason}
    end.

mech_step(#state{error = Reason}, _ClientIn) when Reason =/= undefined ->
    {error, Reason};
mech_step(State, ClientIn) when is_binary(ClientIn) ->
    try
        do_step(State, ClientIn)
    catch
        Class:Reason:Stack ->
            ?ERROR_MSG("SASL GSSAPI failure: ~p:~p~n~p",
                       [Class, Reason, Stack]),
            {error, not_authorized}
    end.

format_error(not_authorized) ->
    {'not-authorized', <<"Kerberos authentication failed">>};
format_error(_Reason) ->
    {'not-authorized', <<"Kerberos authentication failed">>}.

%%%===================================================================
%%% Internal functions
%%%===================================================================

do_step(#state{stage = initial, gss_opts = Opts} = State, ClientIn) ->
    case safe_accept(ClientIn, Opts) of
        {ok, Token, Gss} ->
            {continue, Token, State#state{stage = ap_rep, gss = Gss}};
        {ok, Gss} ->
            send_sec_layer(State#state{gss = Gss});
        {continue, Token, Gss} ->
            {continue, Token, State#state{stage = continue, gss = Gss}};
        {error, Reason} ->
            gss_error(Reason)
    end;
do_step(#state{stage = continue, gss = Gss} = State, ClientIn) ->
    case safe_continue(ClientIn, Gss) of
        {ok, Token, Gss1} ->
            {continue, Token, State#state{stage = ap_rep, gss = Gss1}};
        {ok, Gss1} ->
            send_sec_layer(State#state{gss = Gss1});
        {continue, Token, Gss1} ->
            {continue, Token, State#state{stage = continue, gss = Gss1}};
        {error, Reason, _Gss1} ->
            gss_error(Reason);
        {error, Reason} ->
            gss_error(Reason)
    end;
do_step(#state{stage = ap_rep} = State, <<>>) ->
    %% The client's response to the AP-REP challenge is empty.
    send_sec_layer(State);
do_step(#state{stage = ap_rep} = State, ClientIn) ->
    %% Be liberal: some clients skip the empty response and send the
    %% wrapped security-layer selection immediately.
    finish_sec_layer(ClientIn, State);
do_step(#state{stage = sec_layer} = State, ClientIn) ->
    finish_sec_layer(ClientIn, State).

safe_accept(Token, Opts) when is_binary(Token) ->
    case byte_size(Token) =< ?MAX_TOKEN_SIZE of
        true ->
            gss_call(fun() -> gss_krb5:accept(Token, Opts) end);
        false ->
            {error, token_too_large}
    end.

safe_continue(Token, Gss) when is_binary(Token) ->
    case byte_size(Token) =< ?MAX_TOKEN_SIZE of
        true ->
            gss_call(fun() -> gss_krb5:continue(Token, Gss) end);
        false ->
            {error, token_too_large}
    end.

send_sec_layer(#state{gss = Gss} = State) ->
    %% RFC 4752: no security layer, maximum output message size 0.
    case wrap_integrity(<<1, 0, 0, 0>>, Gss) of
        {ok, Token, Gss1} ->
            {continue, Token, State#state{stage = sec_layer, gss = Gss1}};
        {error, Reason} ->
            gss_error(Reason)
    end.

wrap_integrity(Data, Gss) ->
    case erlang:function_exported(gss_krb5, wrap, 3) of
        true ->
            gss_call(fun() -> gss_krb5:wrap(Data, Gss, false) end);
        false ->
            {error, integrity_only_wrap_unsupported}
    end.

finish_sec_layer(ClientIn, #state{gss = Gss} = State) ->
    case gss_call(fun() -> gss_krb5:unwrap(ClientIn, Gss) end) of
        {ok, <<1:8, 0:24, Authzid/binary>>, Gss1} ->
            check_principal(Gss1, Authzid, State);
        {ok, <<Layer:8, MaxBuf:24, _/binary>>, _Gss1} ->
            gss_error({bad_security_layer, Layer, MaxBuf});
        {ok, _Other, _Gss1} ->
            gss_error(bad_security_layer_token);
        {error, Reason, _Gss1} ->
            gss_error(Reason);
        {error, Reason} ->
            gss_error(Reason)
    end.

check_principal(Gss, Authzid, State) ->
    case {gss_krb5:peer_name(Gss), gss_krb5:local_name(Gss)} of
        {{ok, {CRealm, CName}}, {ok, {SRealm, SName}}} ->
            case check_names(CRealm, CName, SRealm, SName, State) of
                {ok, User} ->
                    check_user(Authzid, User, State);
                {error, Reason} ->
                    gss_error(Reason)
            end;
        _ ->
            gss_error(no_peer_name)
    end.

check_names(CRealm, CName, SRealm, SName,
            #state{realm = Realm, service = Service, host = Host}) ->
    case to_binary(CRealm) =:= Realm of
        false ->
            {error, bad_client_realm};
        true ->
            case to_binary(SRealm) =:= Realm of
                false ->
                    {error, bad_service_realm};
                true ->
                    check_service_name(SName, Service, Host, CName)
            end
    end.

check_service_name(#'PrincipalName'{'name-type' = 2,
                                    'name-string' = [Svc, Host1]},
                   Service, Host, CName) ->
    case {to_binary(Svc) =:= Service, to_binary(Host1) =:= Host} of
        {true, true} ->
            case CName of
                #'PrincipalName'{'name-type' = 1, 'name-string' = [User]} ->
                    {ok, to_binary(User)};
                _ ->
                    {error, bad_client_principal}
            end;
        _ ->
            {error, bad_service_principal}
    end;
check_service_name(_SName, _Service, _Host, _CName) ->
    {error, bad_service_principal}.

check_user(Authzid, User, #state{host = Host} = State) ->
    UserExists = case State#state.user_exists_fun of
                     Fun when is_function(Fun, 2) -> Fun;
                     _ -> fun ejabberd_auth:user_exists/2
                 end,
    case jid:nodeprep(User) of
        error ->
            {error, bad_username};
        <<>> ->
            {error, bad_username};
        LUser ->
            case check_authzid(Authzid, LUser, Host) of
                ok ->
                    case UserExists(LUser, Host) of
                        true ->
                            {ok, [{username, LUser}, {authzid, LUser},
                                  {auth_module, gssapi}]};
                        false ->
                            {error, not_authorized}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end
    end.

check_authzid(<<>>, _User, _Host) ->
    ok;
check_authzid(Authzid, User, Host) ->
    case parse_authzid(Authzid, Host) of
        {ok, AuthzUser} ->
            case jid:nodeprep(AuthzUser) of
                User -> ok;
                _ -> {error, not_authorized}
            end;
        error ->
            {error, bad_authzid}
    end.

parse_authzid(Authzid, Host) ->
    case binary:split(Authzid, <<"@">>, [global]) of
        [User] ->
            {ok, User};
        [User, Host] ->
            {ok, User};
        _ ->
            error
    end.

safe_get_config(Host) ->
    try
        ejabberd_sasl_gssapi_cache:get_config(Host)
    catch
        _:_ ->
            {error, not_available}
    end.

gss_call(Fun) ->
    try
        Fun()
    catch
        Class:Reason:Stack ->
            ?DEBUG("GSSAPI call failed: ~p:~p~n~p",
                   [Class, Reason, Stack]),
            {error, {Class, Reason}}
    end.

gss_error(Reason) ->
    ?DEBUG("SASL GSSAPI authentication failed: ~p", [Reason]),
    {error, not_authorized}.

to_binary(B) when is_binary(B) ->
    B;
to_binary(L) when is_list(L) ->
    unicode:characters_to_binary(L).

-ifdef(TEST).
-include_lib("eunit/include/eunit.hrl").

test_state(Opts) ->
    #state{host = <<"example.com">>,
           realm = <<"EXAMPLE.COM">>,
           service = <<"xmpp">>,
           gss_opts = Opts,
           user_exists_fun = fun(_, _) -> true end}.

parse_authzid_test() ->
    ?assertEqual({ok, <<"user">>},
                 parse_authzid(<<"user">>, <<"example.com">>)),
    ?assertEqual({ok, <<"user">>},
                 parse_authzid(<<"user@example.com">>,
                               <<"example.com">>)),
    ?assertEqual(error,
                 parse_authzid(<<"user@other.example">>,
                               <<"example.com">>)),
    ?assertEqual(error,
                 parse_authzid(<<"a@b@c">>, <<"example.com">>)).

check_names_test() ->
    State = #state{realm = <<"EXAMPLE.COM">>,
                   service = <<"xmpp">>,
                   host = <<"example.com">>},
    CName = #'PrincipalName'{'name-type' = 1,
                             'name-string' = ["user"]},
    SName = #'PrincipalName'{'name-type' = 2,
                             'name-string' = ["xmpp", "example.com"]},
    WrongSName = #'PrincipalName'{'name-type' = 2,
                                  'name-string' = ["host", "example.com"]},
    ?assertEqual({ok, <<"user">>},
                 check_names("EXAMPLE.COM", CName, "EXAMPLE.COM",
                             SName, State)),
    ?assertMatch({error, bad_client_realm},
                 check_names("OTHER.REALM", CName, "EXAMPLE.COM",
                             SName, State)),
    ?assertMatch({error, bad_service_principal},
                 check_names("EXAMPLE.COM", CName, "EXAMPLE.COM",
                             WrongSName, State)).

-endif.
