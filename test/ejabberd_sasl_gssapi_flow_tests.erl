-module(ejabberd_sasl_gssapi_flow_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("kerlberos/include/KRB5.hrl").

flow_test() ->
    {State0, ClientToken, Init0} = start_context(),
    {continue, APRep, State1} =
        ejabberd_sasl_gssapi:mech_step(State0, ClientToken),
    {ok, Init1} = gss_krb5:continue(APRep, Init0),
    {continue, Offer, State2} =
        ejabberd_sasl_gssapi:mech_step(State1, <<>>),
    {ok, <<1, 0, 0, 0>>, Init2} = gss_krb5:unwrap(Offer, Init1),
    {ok, Select, _Init3} = gss_krb5:wrap(<<1, 0, 0, 0>>, Init2, false),
    ?assertEqual({ok, [{username, <<"user">>},
                       {authzid, <<"user">>},
                       {auth_module, gssapi}]},
                 ejabberd_sasl_gssapi:mech_step(State2, Select)).

authzid_test() ->
    {State0, ClientToken, Init0} = start_context(),
    {continue, APRep, State1} =
        ejabberd_sasl_gssapi:mech_step(State0, ClientToken),
    {ok, Init1} = gss_krb5:continue(APRep, Init0),
    {continue, Offer, State2} =
        ejabberd_sasl_gssapi:mech_step(State1, <<>>),
    {ok, _, Init2} = gss_krb5:unwrap(Offer, Init1),
    {ok, Select, _} = gss_krb5:wrap(<<1, 0, 0, 0, "user">>, Init2, false),
    ?assertMatch({ok, [{username, <<"user">>} | _]},
                 ejabberd_sasl_gssapi:mech_step(State2, Select)).

bad_authzid_test() ->
    {State0, ClientToken, Init0} = start_context(),
    {continue, APRep, State1} =
        ejabberd_sasl_gssapi:mech_step(State0, ClientToken),
    {ok, Init1} = gss_krb5:continue(APRep, Init0),
    {continue, Offer, State2} =
        ejabberd_sasl_gssapi:mech_step(State1, <<>>),
    {ok, _, Init2} = gss_krb5:unwrap(Offer, Init1),
    {ok, Select, _} = gss_krb5:wrap(<<1, 0, 0, 0, "other">>, Init2, false),
    ?assertEqual({error, not_authorized},
                 ejabberd_sasl_gssapi:mech_step(State2, Select)).

bad_security_layer_test() ->
    {State0, ClientToken, Init0} = start_context(),
    {continue, APRep, State1} =
        ejabberd_sasl_gssapi:mech_step(State0, ClientToken),
    {ok, Init1} = gss_krb5:continue(APRep, Init0),
    {continue, Offer, State2} =
        ejabberd_sasl_gssapi:mech_step(State1, <<>>),
    {ok, _, Init2} = gss_krb5:unwrap(Offer, Init1),
    {ok, Select, _} = gss_krb5:wrap(<<2, 0, 0, 0>>, Init2, false),
    ?assertEqual({error, not_authorized},
                 ejabberd_sasl_gssapi:mech_step(State2, Select)).

start_context() ->
    Realm = "EXAMPLE.COM",
    User = "user",
    Service = ["xmpp", "example.com"],
    ServiceKey = krb_crypto:random_to_key(aes256_hmac_sha1),
    SessionKey = krb_crypto:random_to_key(aes256_hmac_sha1),
    Now = krb_proto:system_time_to_krbtime(erlang:system_time(second), second),
    End = krb_proto:system_time_to_krbtime(
            erlang:system_time(second) + 3600, second),
    Ticket0 = #'Ticket'{
        'tkt-vno' = 5,
        realm = Realm,
        sname = #'PrincipalName'{'name-type' = 2, 'name-string' = Service},
        'enc-part' = #'EncTicketPart'{
            flags = sets:from_list([initial, pre_auth]),
            key = SessionKey,
            crealm = Realm,
            cname = #'PrincipalName'{'name-type' = 1,
                                     'name-string' = [User]},
            transited = #'TransitedEncoding'{'tr-type' = 0,
                                             contents = <<>>},
            authtime = Now,
            starttime = Now,
            endtime = End
        }
    },
    TicketEnc = krb_proto:encrypt(ServiceKey, kdc_rep_ticket, Ticket0),
    #'Ticket'{'enc-part' = ED0} = TicketEnc,
    Ticket = TicketEnc#'Ticket'{'enc-part' = ED0#'EncryptedData'{kvno = 1}},
    KeyTab = [#{realm => Realm,
                principal => Service,
                timestamp => Now,
                version => 1,
                key => ServiceKey}],
    Opts = #{keytab => KeyTab,
             chan_bindings => <<0:128>>,
             mutual_auth => true,
             sequence => true,
             confidentiality => true,
             integrity => true,
             max_skew => 300000,
             replay_check => fun(_) -> ok end},
    TicketInfo = #{realm => Realm,
                   key => SessionKey,
                   ticket => Ticket,
                   svc_realm => Realm,
                   principal => [User]},
    {continue, ClientToken, Init0} =
        gss_krb5:initiate(#{chan_bindings => <<0:128>>,
                            ticket => TicketInfo,
                            mutual_auth => true,
                            sequence => true,
                            confidentiality => true,
                            integrity => true}),
    {ejabberd_sasl_gssapi:test_state(Opts), ClientToken, Init0}.
