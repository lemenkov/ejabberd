# SASL GSSAPI prototype patches

`kerlberos-sasl-gssapi.patch` applies on top of
[`kerlberos`](https://github.com/arekinath/kerlberos) `v2.0.3`
(commit `b6a27d1cc6650eff9567d17ac7b71955f8e4d921`).

It contains:

- the integrity-only `GSS_Wrap` / `GSS_Unwrap` support needed by RFC 4752
  (upstream PR #3), plus the missing `wrap/3` export;
- an application-supplied `replay_check` callback, invoked with
  `{Crealm, CName, CTime, CUSec, SRealm, SName}`;
- constant-time MAC/checksum comparisons in `gss_krb5` and `krb_crypto`
  using `crypto:hash_equals/2`;
- rejection of a mismatched fallback checksum instead of a crashing
  pattern match;
- rejection of missing authenticator checksums unless the caller sets
  `allow_missing_checksum => true`;
- validation of the ticket `starttime` and the `invalid`/`postdated`
  flags;
- sending an AP-REP only when the client requested mutual authentication;
- skipping unsupported keytab enctypes instead of rejecting the whole
  keytab, and treating kvno 0 as a wildcard;
- eunit coverage for integrity-only wrap/unwrap, the replay callback,
  constant-time comparison, keytab enctype skipping, kvno wildcards, and
  keytab file errors.

This extends the open
[kerlberos PR #3](https://github.com/arekinath/kerlberos/pull/3) with the
missing `wrap/3` export and the acceptor hardening above. The branch is
published as `lemenkov/kerlberos:sasl-gssapi`.

Apply it in a kerlberos checkout:

```sh
git clone git@github.com:arekinath/kerlberos.git
cd kerlberos
git checkout v2.0.3
git apply /path/to/kerlberos-sasl-gssapi.patch
rebar3 compile
```

`xmpp-sasl-registry.patch` applies on top of the previously pinned
`xmpp` dependency (`479e5ae578021eee846402074b02d31e742040af`). It adds
`xmpp_sasl:register_mechanism/2`, `unregister_mechanism/1`, and
`registered_mechanisms/0`, and makes `listmech/0` and `get_mod/1` consult
the registry.

The dependency pins in `rebar.config` point at forks containing these
changes:

- `https://github.com/lemenkov/kerlberos.git`
  `25850816ad4e7c5f42b9aec88decc5df8e66b02d`
- `https://github.com/lemenkov/xmpp.git`
  `d476fc0d5da7d9acea88f35d2970ad57648b7e80`

The two patch files are kept for review and as an upstreaming reference.

Upstream drafts:

- <https://github.com/processone/xmpp/pull/124>
- <https://github.com/arekinath/kerlberos/pull/5>
