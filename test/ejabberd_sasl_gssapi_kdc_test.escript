#!/usr/bin/env escript
%% -*- erlang -*-
%%
%% End-to-end SASL GSSAPI check against a real MIT KDC.
%%
%% The shell wrapper test/gssapi_kdc.sh starts a temporary KDC and exports
%% KRB5_TEST_PORT and KRB5_TEST_KEYTAB. This script obtains a real service
%% ticket and drives ejabberd_sasl_gssapi through the complete exchange.

main(_) ->
    Port = list_to_integer(os:getenv("KRB5_TEST_PORT", "10088")),
    Realm = os:getenv("KRB5_TEST_REALM", "EXAMPLE.COM"),
    User = os:getenv("KRB5_TEST_USER", "user"),
    Password = list_to_binary(os:getenv("KRB5_TEST_PASS", "userpass")),
    KeyTabPath = os:getenv("KRB5_TEST_KEYTAB"),
    Service = ["xmpp", "example.com"],

    application:set_env(kerlberos, realms,
                        [{'default', [{use_dns, false},
                                      {kdc, [{"127.0.0.1", Port}]}]}]),
    {ok, _} = application:ensure_all_started(kerlberos),
    {ok, RealmPid} = krb_realm:open(Realm),
    {ok, TGT} = krb_realm:authenticate(RealmPid, [User], Password),
    {ok, Ticket} = krb_realm:obtain_ticket(RealmPid, TGT, Service),
    {ok, KeyTab} = krb_mit_keytab:file(KeyTabPath),

    Opts = #{keytab => KeyTab,
             chan_bindings => <<0:128>>,
             mutual_auth => true,
             sequence => true,
             confidentiality => true,
             integrity => true,
             max_skew => 300000,
             replay_check => fun(_) -> ok end},
    State0 = ejabberd_sasl_gssapi:test_state(Opts),
    {continue, ClientToken, Init0} =
        gss_krb5:initiate(#{chan_bindings => <<0:128>>,
                            ticket => Ticket,
                            mutual_auth => true,
                            sequence => true,
                            confidentiality => true,
                            integrity => true}),
    {continue, APRep, State1} =
        ejabberd_sasl_gssapi:mech_step(State0, ClientToken),
    {ok, Init1} = gss_krb5:continue(APRep, Init0),
    {continue, Offer, State2} =
        ejabberd_sasl_gssapi:mech_step(State1, <<>>),
    {ok, <<1, 0, 0, 0>>, Init2} = gss_krb5:unwrap(Offer, Init1),
    {ok, Select, _} = gss_krb5:wrap(<<1, 0, 0, 0>>, Init2, false),
    {ok, Props} = ejabberd_sasl_gssapi:mech_step(State2, Select),
    Expected = [{username, list_to_binary(User)},
                {authzid, list_to_binary(User)},
                {auth_module, gssapi}],
    case Props of
        Expected ->
            io:format("GSSAPI real-KDC flow: ok~n"),
            halt(0);
        _ ->
            io:format("unexpected props: ~p~n", [Props]),
            halt(1)
    end.
