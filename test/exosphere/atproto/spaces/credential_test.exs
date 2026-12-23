defmodule Exosphere.ATProto.Spaces.CredentialTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Exosphere.ATProto.Base58
  alias Exosphere.ATProto.Identity.Document
  alias Exosphere.ATProto.OAuth.{DPoP, JWK, Session}
  alias Exosphere.ATProto.Spaces.{Credential, HttpSignature}
  alias Exosphere.ATProto.Spaces.Token

  @pds "https://pds.example.com"
  @space_host "https://space-host.example.com"
  @authority "did:plc:spaceauthority"
  @user "did:plc:alice"
  @space "at:space/" <> @authority <> "/com.example.group/default"
  @client_id "https://app.example.com/client-metadata.json"
  @now 1_800_000_000

  # Mocks record the last request in the process dictionary and serve the
  # response the test staged there — each test process has its own.
  defmodule RecordingHTTP do
    @behaviour Exosphere.ATProto.HTTP.Behaviour

    @impl true
    def get(url, opts \\ []) do
      Process.put(:last_get, {url, opts})
      staged(:get_response, {:ok, %{status: 404, headers: [], body: %{}}})
    end

    @impl true
    def post(url, opts \\ []) do
      Process.put(:last_post, {url, opts})
      staged(:post_response, {:ok, %{status: 404, headers: [], body: %{}}})
    end

    @impl true
    def request(method, url, opts \\ []),
      do: (method == :get && get(url, opts)) || post(url, opts)

    defp staged(key, default) do
      Process.get(key) || default
    end
  end

  # A resource server that challenges the first request for a DPoP nonce
  # (401 + DPoP-Nonce, as a PDS does) and serves the staged response after.
  defmodule NonceHTTP do
    @behaviour Exosphere.ATProto.HTTP.Behaviour

    @impl true
    def get(url, opts \\ []), do: request(:get, url, opts)

    @impl true
    def post(url, opts \\ []), do: request(:post, url, opts)

    @impl true
    def request(method, url, opts \\ []) do
      seen = Process.get(:nonce_requests, [])
      Process.put(:nonce_requests, seen ++ [{method, url, opts}])

      if seen == [] do
        {:ok,
         %{
           status: 401,
           headers: [
             {"www-authenticate", ~s(DPoP error="use_dpop_nonce")},
             {"dpop-nonce", "nonce-1"}
           ],
           body: %{"error" => "use_dpop_nonce"}
         }}
      else
        Process.get(:nonce_response) || {:ok, %{status: 200, headers: [], body: %{}}}
      end
    end
  end

  defp proof_claims(headers) do
    {"dpop", proof} = List.keyfind(headers, "dpop", 0)
    [_header, payload, _sig] = String.split(proof, ".")
    payload |> Base.url_decode64!(padding: false) |> Jason.decode!()
  end

  # NonceStore is global and keyed by origin; a unique host keeps async tests
  # from seeing each other's nonces.
  defp unique_pds, do: "https://pds-#{System.unique_integer([:positive])}.example.com"

  setup do
    {:ok, user} = JWK.generate(:secp256k1)
    {:ok, authority} = JWK.generate(:secp256k1)
    {:ok, app} = JWK.generate(:p256)
    {:ok, dpop_key} = DPoP.generate_key()
    {:ok, key} = HttpSignature.generate_key()

    %{
      key: key,
      user: user,
      authority: authority,
      app: app,
      dpop_key: dpop_key,
      authority_doc: did_document(@authority, authority)
    }
  end

  defp delegation_jwt(ctx, opts \\ []) do
    {:ok, jwt} =
      Token.sign(
        :delegation,
        [iss: @user, sub: @space, aud: Token.space_host_aud(@authority), iat: @now] ++ opts,
        ctx.user
      )

    jwt
  end

  defp credential_jwt(ctx, key) do
    {:ok, jwt} =
      Token.sign(
        :credential,
        [iss: @authority, sub: @space, key_id: key.did_key, iat: @now],
        ctx.authority
      )

    jwt
  end

  test "clients reject alpha requests and responses for another space", ctx do
    legacy = "at://did:plc:owner/space/com.example.group/default"

    assert {:error, :invalid_space_ref} =
             Credential.get_delegation_token(@pds, legacy, http: RecordingHTTP)

    token = delegation_jwt(ctx)
    Process.put(:get_response, {:ok, %{status: 200, headers: [], body: %{"token" => token}}})

    assert {:error, :bad_subject} =
             Credential.get_delegation_token(@pds, @space <> "2", http: RecordingHTTP)

    jwt = credential_jwt(ctx, ctx.key)
    Process.put(:post_response, {:ok, %{status: 200, headers: [], body: %{"credential" => jwt}}})

    assert {:error, :bad_subject} =
             Credential.authorize_space_sync(@space_host, @space <> "2", nil,
               key: ctx.key,
               http: RecordingHTTP
             )
  end

  test "get_delegation_token calls the PDS OAuth-authed with the space ref", ctx do
    delegation = delegation_jwt(ctx)

    Process.put(:get_response, {:ok, %{status: 200, headers: [], body: %{"token" => delegation}}})

    assert {:ok, ^delegation} =
             Credential.get_delegation_token(@pds, @space,
               headers: [{"authorization", "Bearer tok"}],
               http: RecordingHTTP
             )

    {url, opts} = Process.get(:last_get)

    assert url ==
             @pds <>
               "/xrpc/com.atproto.space.getDelegationToken?space=" <>
               URI.encode_www_form(@space)

    assert {"authorization", "Bearer tok"} in (opts[:headers] || [])
  end

  test "get_delegation_token DPoP-signs under an OAuth session, with nonce retry", ctx do
    delegation = delegation_jwt(ctx)
    pds = unique_pds()

    session = %Session{
      sub: @user,
      access_token: "access-jwt",
      scope: ["atproto"],
      pds: pds,
      dpop_key: ctx.dpop_key
    }

    Process.put(
      :nonce_response,
      {:ok, %{status: 200, headers: [], body: %{"token" => delegation}}}
    )

    assert {:ok, ^delegation} =
             Credential.get_delegation_token(pds, @space, session: session, http: NonceHTTP)

    assert [{:get, url, first}, {:get, url, retry}] = Process.get(:nonce_requests)
    assert String.starts_with?(url, pds <> "/xrpc/com.atproto.space.getDelegationToken?space=")

    # DPoP scheme, never Bearer: the session's access token is DPoP-bound.
    assert {"authorization", "DPoP access-jwt"} in retry[:headers]
    refute Enum.any?(retry[:headers], &match?({"authorization", "Bearer " <> _}, &1))

    {"dpop", proof} = List.keyfind(retry[:headers], "dpop", 0)
    assert {:ok, _} = DPoP.verify_proof(proof, "GET", url, credential: "access-jwt")
    refute Map.has_key?(proof_claims(first[:headers]), "nonce")
    assert proof_claims(retry[:headers])["nonce"] == "nonce-1"
  end

  test "get_delegation_token surfaces http errors" do
    Process.put(
      :get_response,
      {:ok, %{status: 401, headers: [], body: %{"error" => "ExpiredToken"}}}
    )

    assert {:error, {:http_error, 401}} =
             Credential.get_delegation_token(@pds, @space, http: RecordingHTTP)
  end

  test "authorize_space_sync sends the key and delegation in the body, unauthenticated", ctx do
    delegation = delegation_jwt(ctx)
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok, %{status: 200, headers: [], body: %{"credential" => credential}}}
    )

    # No spaceRev before the space's first update.
    assert {:ok, %{credential: ^credential, key: key, space_rev: nil}} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               http: RecordingHTTP
             )

    assert key == ctx.key

    {url, opts} = Process.get(:last_post)
    # November 12: getSpaceCredential is authorizeSpaceSync.
    assert url == @space_host <> "/xrpc/com.atproto.space.authorizeSpaceSync"

    # atproto 7b8e094: no Authorization, no DPoP — everything is in the body.
    assert :error = find_header(opts[:headers], "authorization")
    assert :error = find_header(opts[:headers], "dpop")

    assert opts[:json] == %{
             "space" => @space,
             "credentialKey" => ctx.key.did_key,
             "delegationToken" => delegation
           }
  end

  test "authorize_space_sync without a delegation token asks a public space for a credential",
       ctx do
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok, %{status: 200, headers: [], body: %{"credential" => credential}}}
    )

    assert {:ok, %{credential: ^credential}} =
             Credential.authorize_space_sync(@space_host, @space, nil,
               key: ctx.key,
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    refute Map.has_key?(opts[:json], "delegationToken")
  end

  test "a minted credential presents itself with a verifiable signature", ctx do
    credential = credential_jwt(ctx, ctx.key)
    cred = %{credential: credential, key: ctx.key}

    assert {:ok, headers} = Credential.presentation_headers(cred, @user)

    assert {"authorization", "Atproto-Space-Credential " <> ^credential} =
             List.keyfind(headers, "authorization", 0)

    assert {"atproto-space-audience", @user} = List.keyfind(headers, "atproto-space-audience", 0)

    # Verifiers find the signature by its tag, under any label (the reference
    # signer's label is `sig` since November 12).
    {"signature-input", input} = List.keyfind(headers, "signature-input", 0)

    assert input =~
             ~r/\A[a-z*][a-z0-9_.*-]*=\("authorization" "atproto-space-audience"\);.*tag="atproto-space-credential"/

    assert {:ok, %{payload: %{"sub" => @space}}} =
             Credential.verify_request(headers,
               audience: @user,
               document: ctx.authority_doc,
               sub: @space,
               now: @now
             )
  end

  test "verify_request checks the scheme, the signature, and the audience", ctx do
    credential = credential_jwt(ctx, ctx.key)

    {:ok, headers} =
      Credential.presentation_headers(%{credential: credential, key: ctx.key}, @user)

    opts = [audience: @user, document: ctx.authority_doc, now: @now]

    # The scheme is recognised case-insensitively — but the signature covers
    # the value exactly as sent, so re-casing it after signing breaks it.
    lower =
      List.keystore(
        headers,
        "authorization",
        0,
        {"authorization", "atproto-space-credential " <> credential}
      )

    assert {:error, :invalid_http_signature} = Credential.verify_request(lower, opts)

    bearer =
      List.keystore(headers, "authorization", 0, {"authorization", "Bearer " <> credential})

    assert {:error, :wrong_auth_scheme} = Credential.verify_request(bearer, opts)

    assert {:error, :bad_audience} =
             Credential.verify_request(headers, Keyword.put(opts, :audience, "did:plc:other"))

    # Signed by a key other than the credential's cnf.kid.
    {:ok, other_headers} =
      Credential.presentation_headers(%{credential: credential, key: sig_key()}, @user)

    assert {:error, :invalid_http_signature} = Credential.verify_request(other_headers, opts)

    no_sig = List.keydelete(headers, "signature", 0)
    # Signatures are found by tag (section 5); with no Signature field there
    # is no credential signature to find.
    assert {:error, :missing_http_signature} = Credential.verify_request(no_sig, opts)
  end

  test "verify_request combines repeated signature field lines before the tag lookup", ctx do
    credential = credential_jwt(ctx, ctx.key)
    cred = %{credential: credential, key: ctx.key}
    {:ok, headers} = Credential.presentation_headers(cred, @user)
    opts = [audience: @user, document: ctx.authority_doc, now: @now]

    {"signature-input", "sig=" <> input} = List.keyfind(headers, "signature-input", 0)
    {"signature", "sig=" <> signature} = List.keyfind(headers, "signature", 0)
    base = Enum.reject(headers, fn {k, _} -> k in ["signature-input", "signature"] end)

    # The credential signature on a second field line, behind an unrelated
    # one: Node joins the lines with ", " and the reference accepts it.
    second_line =
      base ++
        [
          {"Signature-Input", ~s[other=("authorization");tag="unrelated"]},
          {"Signature-Input", "sig=" <> input},
          {"Signature", "other=:AAAA:"},
          {"Signature", "sig=" <> signature}
        ]

    assert {:ok, _} = Credential.verify_request(second_line, opts)

    # Two credential-tagged signatures on separate lines: section 5 requires
    # exactly one, under any label.
    two_tagged =
      base ++
        [
          {"signature-input", "sig=" <> input},
          {"signature-input", "sig2=" <> input},
          {"signature", "sig=" <> signature},
          {"signature", "sig2=" <> signature}
        ]

    assert {:error, :multiple_http_signatures} = Credential.verify_request(two_tagged, opts)
  end

  test "verify_request takes Req-style list-valued header maps", ctx do
    credential = credential_jwt(ctx, ctx.key)

    {:ok, headers} =
      Credential.presentation_headers(%{credential: credential, key: ctx.key}, @user)

    req_style = Map.new(headers, fn {k, v} -> {k, [v]} end)

    assert {:ok, %{payload: %{"sub" => @space}}} =
             Credential.verify_request(req_style,
               audience: @user,
               document: ctx.authority_doc,
               now: @now
             )
  end

  test "authorize_space_sync carries a client attestation when gating", ctx do
    delegation = delegation_jwt(ctx)
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok, %{status: 200, headers: [], body: %{"credential" => credential}}}
    )

    {:ok, attestation} =
      Credential.mint_client_attestation(
        @client_id,
        Token.space_host_aud(@authority),
        ctx.app,
        iat: @now
      )

    assert {:ok, _} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               client_attestation: attestation,
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    assert opts[:json]["clientAttestation"] == attestation
  end

  test "authorize_space_sync catches a credential bound to another key", ctx do
    delegation = delegation_jwt(ctx)

    evil = credential_jwt(ctx, sig_key())

    Process.put(:post_response, {:ok, %{status: 200, headers: [], body: %{"credential" => evil}}})

    assert {:error, :credential_bound_to_other_key} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               http: RecordingHTTP
             )
  end

  test "authorize_space_sync surfaces host refusals with their error code", ctx do
    delegation = delegation_jwt(ctx)

    Process.put(
      :post_response,
      {:ok, %{status: 403, headers: [], body: %{"error" => "SpaceNotFound"}}}
    )

    assert {:error, {:http_error, 403, "SpaceNotFound"}} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               http: RecordingHTTP
             )
  end

  test "authorize_space_sync types the refusals that change what a syncer does", ctx do
    for {code, expected} <- [
          {"SpaceDeleted", :space_deleted},
          {"RepoTakendown", :repo_takendown},
          {"RepoDeactivated", :repo_deactivated},
          # Renamed from UserNotAuthorized on November 12.
          {"AccountNotAuthorized", :account_not_authorized},
          {"AppNotAuthorized", :app_not_authorized},
          {"NotAuthorized", :not_authorized},
          {"RegistrationNotConfirmed", :registration_not_confirmed},
          {"UpstreamFailure", :upstream_failure}
        ] do
      Process.put(
        :post_response,
        {:ok, %{status: 400, headers: [], body: %{"error" => code, "message" => "..."}}}
      )

      assert {:error, ^expected} =
               Credential.authorize_space_sync(@space_host, @space, nil,
                 key: ctx.key,
                 http: RecordingHTTP
               )
    end
  end

  # -- authorizeSpaceSync: notify and spaceRev (November 12) ------------------

  test "authorize_space_sync registers for notifications and returns spaceRev", ctx do
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok,
       %{
         status: 200,
         headers: [],
         body: %{"credential" => credential, "spaceRev" => "3kbcq3p7ad3a2"}
       }}
    )

    token = String.duplicate("t", 512)

    assert {:ok, %{credential: ^credential, space_rev: "3kbcq3p7ad3a2"}} =
             Credential.authorize_space_sync(@space_host, @space, nil,
               key: ctx.key,
               notify: [endpoint: "https://syncer.example.com", token: token],
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)

    assert opts[:json]["notify"] == %{
             "endpoint" => "https://syncer.example.com",
             "token" => token
           }

    # A map works as well as a keyword list.
    assert {:ok, _} =
             Credential.authorize_space_sync(@space_host, @space, nil,
               key: ctx.key,
               notify: %{endpoint: "http://localhost:3000", token: "secret"},
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    assert opts[:json]["notify"]["endpoint"] == "http://localhost:3000"
  end

  test "authorize_space_sync refuses a malformed notify before sending", ctx do
    for bad <- [
          [endpoint: "https://syncer.example.com", token: String.duplicate("t", 513)],
          [endpoint: "https://syncer.example.com"],
          [token: "secret"],
          [endpoint: "syncer.example.com", token: "secret"],
          [endpoint: "ftp://syncer.example.com", token: "secret"],
          [endpoint: "https://syncer.example.com", token: 42],
          "https://syncer.example.com"
        ] do
      assert {:error, :invalid_notify} =
               Credential.authorize_space_sync(@space_host, @space, nil,
                 key: ctx.key,
                 notify: bad,
                 http: RecordingHTTP
               )
    end

    refute Process.get(:last_post)
  end

  test "authorize_space_sync rejects a spaceRev that is not a TID", ctx do
    credential = credential_jwt(ctx, ctx.key)

    for rev <- ["not-a-tid", 7] do
      Process.put(
        :post_response,
        {:ok, %{status: 200, headers: [], body: %{"credential" => credential, "spaceRev" => rev}}}
      )

      assert {:error, :invalid_space_rev} =
               Credential.authorize_space_sync(@space_host, @space, nil,
                 key: ctx.key,
                 http: RecordingHTTP
               )
    end
  end

  test "decode_authorization_request shapes the space host's input", ctx do
    assert {:ok,
            %{
              space: @space,
              credential_key: did_key,
              delegation_token: nil,
              client_attestation: nil,
              notify: nil
            }} =
             Credential.decode_authorization_request(%{
               "space" => @space,
               "credentialKey" => ctx.key.did_key
             })

    assert did_key == ctx.key.did_key

    assert {:ok,
            %{
              delegation_token: "d",
              client_attestation: "a",
              notify: %{endpoint: "https://syncer.example.com", token: "t"}
            }} =
             Credential.decode_authorization_request(%{
               "space" => @space,
               "credentialKey" => ctx.key.did_key,
               "delegationToken" => "d",
               "clientAttestation" => "a",
               "notify" => %{"endpoint" => "https://syncer.example.com", "token" => "t"}
             })

    base = %{"space" => @space, "credentialKey" => ctx.key.did_key}

    # A secp256k1 did:key is not a credential key.
    {:ok, k256} = JWK.generate(:secp256k1)
    {:ok, k256_pub, :secp256k1} = JWK.to_public_key(JWK.to_public(k256))
    k256_did_key = "did:key:z" <> Base58.encode(<<0xE7, 0x01, k256_pub::binary>>)

    assert {:error, :invalid_credential_key} =
             Credential.decode_authorization_request(%{base | "credentialKey" => k256_did_key})

    for notify <- [
          %{"endpoint" => "https://syncer.example.com", "token" => String.duplicate("t", 513)},
          %{"endpoint" => "not a uri", "token" => "t"},
          %{"endpoint" => "https://syncer.example.com"},
          "https://syncer.example.com"
        ] do
      assert {:error, :invalid_notify} =
               Credential.decode_authorization_request(Map.put(base, "notify", notify))
    end

    for bad <- [
          %{base | "space" => "at://did:plc:x/com.example.post/1"},
          Map.put(base, "delegationToken", 1),
          Map.delete(base, "credentialKey"),
          # Nov 5's field name is not accepted.
          %{"space" => @space, "credentialKid" => ctx.key.did_key}
        ] do
      assert {:error, :invalid_request} = Credential.decode_authorization_request(bad)
    end
  end

  test "authorization_response omits spaceRev before the first update" do
    assert Credential.authorization_response("jwt") == %{"credential" => "jwt"}

    assert Credential.authorization_response("jwt", "3kbcq3p7ad3a2") == %{
             "credential" => "jwt",
             "spaceRev" => "3kbcq3p7ad3a2"
           }
  end

  # -- revocation (notifyCredentialsRevoked) ---------------------------------

  test "verify_request rejects a credential whose jti was revoked for its space", ctx do
    credential = credential_jwt(ctx, ctx.key)
    {:ok, %{payload: %{"jti" => jti}}} = Token.parse(:credential, credential)

    {:ok, headers} =
      Credential.presentation_headers(%{credential: credential, key: ctx.key}, @user)

    opts = [audience: @user, document: ctx.authority_doc, now: @now]

    revoked = MapSet.new([{@space, jti}])
    revoked? = fn space, jti -> MapSet.member?(revoked, {space, jti}) end

    assert {:error, :credential_revoked} =
             Credential.verify_request(headers, [revoked?: revoked?] ++ opts)

    # Revoked in another space: not this credential.
    other? = fn _space, _jti -> false end
    assert {:ok, _} = Credential.verify_request(headers, [revoked?: other?] ++ opts)
  end

  test "notify_credentials_revoked posts the jtis with the caller's service auth" do
    Process.put(:post_response, {:ok, %{status: 200, headers: [], body: nil}})

    assert :ok =
             Credential.notify_credentials_revoked(
               @pds,
               @space,
               ["jti-1", "jti-2"],
               [headers: [{"authorization", "Bearer service-jwt"}]],
               http: RecordingHTTP
             )

    {url, opts} = Process.get(:last_post)
    assert url == @pds <> "/xrpc/com.atproto.space.notifyCredentialsRevoked"
    assert opts[:json] == %{"space" => @space, "credentials" => ["jti-1", "jti-2"]}
    assert {"authorization", "Bearer service-jwt"} in opts[:headers]

    for bad <- [[], List.duplicate("j", 101), [""], [1]] do
      assert {:error, :invalid_revocation} =
               Credential.notify_credentials_revoked(@pds, @space, bad, [headers: []],
                 http: RecordingHTTP
               )
    end
  end

  test "notify_credentials_revoked can mint the authority's service auth per request", ctx do
    Process.put(:post_response, {:ok, %{status: 200, headers: [], body: nil}})

    assert :ok =
             Credential.notify_credentials_revoked(
               @pds,
               @space,
               ["jti-1"],
               [service_auth: [iss: @authority, aud: @user, key: ctx.authority]],
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    {_, "Bearer " <> jwt} = List.keyfind(opts[:headers], "authorization", 0)

    assert {:ok, %{"iss" => @authority, "aud" => @user}} =
             Exosphere.ATProto.XRPC.ServiceAuth.verify(
               jwt,
               fn _, _, _ -> {:ok, JWK.to_public(ctx.authority)} end,
               aud: @user,
               lxm: "com.atproto.space.notifyCredentialsRevoked"
             )
  end

  test "decode_revocation/1 shapes a received notification" do
    assert {:ok, %{space: @space, jtis: ["a"]}} =
             Credential.decode_revocation(%{"space" => @space, "credentials" => ["a"]})

    assert {:error, :invalid_revocation} =
             Credential.decode_revocation(%{"space" => @space, "credentials" => []})

    assert {:error, :invalid_revocation} = Credential.decode_revocation(%{"credentials" => ["a"]})
  end

  test "authorize_space_sync passes transport errors through instead of crashing" do
    Process.put(:post_response, {:error, :econnrefused})

    assert {:error, :econnrefused} =
             Credential.authorize_space_sync(@space_host, @space, "jwt",
               key: sig_key(),
               http: RecordingHTTP
             )
  end

  test "authorize_space_sync requires a credential key" do
    assert {:error, :missing_key} =
             Credential.authorize_space_sync(@space_host, @space, "jwt", http: RecordingHTTP)
  end

  test "verify resolves the authority's space key from its DID document", ctx do
    credential = credential_jwt(ctx, ctx.key)

    assert {:ok, %{payload: payload}} =
             Credential.verify(credential, document: ctx.authority_doc, now: @now)

    assert payload["iss"] == @authority
    assert payload["sub"] == @space
  end

  test "verify rejects a credential signed by the wrong authority", ctx do
    {:ok, other} = JWK.generate(:secp256k1)
    credential = credential_jwt(ctx, ctx.key)
    doc = did_document(@authority, other)

    assert {:error, :invalid_signature} = Credential.verify(credential, document: doc, now: @now)
  end

  test "verify honours an explicit expected subject", ctx do
    credential = credential_jwt(ctx, ctx.key)

    assert {:error, :bad_subject} =
             Credential.verify(credential,
               get_signing_key: fn _, _, _ -> {:ok, JWK.to_public(ctx.authority)} end,
               sub: "at://other",
               now: @now
             )
  end

  # -- the credential's `kid` -----------------------------------------------
  #
  # Since atproto `432ef66` a credential's `kid` is exactly `#atproto`: the
  # dedicated `#atproto_space` key is gone, and a verifier resolves the
  # authority's account key and nothing else.

  test "verify resolves the #atproto key even where a stale #atproto_space is published",
       ctx do
    {:ok, space_jwk} = JWK.generate(:secp256k1)
    credential = credential_jwt(ctx, ctx.key)
    doc = did_document(@authority, ctx.authority, [{"#atproto_space", space_jwk}])

    assert {:ok, %{payload: %{"iss" => @authority}}} =
             Credential.verify(credential, document: doc, now: @now)
  end

  test "verify rejects a credential signed with a key other than #atproto", ctx do
    {:ok, space_jwk} = JWK.generate(:secp256k1)
    credential = signed_credential(space_jwk, ctx.key, [])
    doc = did_document(@authority, ctx.authority, [{"#atproto_space", space_jwk}])

    assert {:error, :invalid_signature} = Credential.verify(credential, document: doc, now: @now)
  end

  test "sign refuses a kid override for a credential", ctx do
    jkt = ctx.key.did_key

    assert {:error, :fixed_kid} =
             Token.sign(
               :credential,
               [iss: @authority, sub: @space, key_id: jkt, kid: "#atproto_space"],
               ctx.authority
             )
  end

  test "verify refuses a credential whose header names any other kid", ctx do
    jkt = ctx.key.did_key

    for kid <- ["#atproto_space", "#atproto_labeler", @authority <> "#atproto", nil] do
      header =
        %{"alg" => "ES256K", "typ" => "atproto-space-credential+jwt"}
        |> then(&if(kid, do: Map.put(&1, "kid", kid), else: &1))

      payload = %{
        "iss" => @authority,
        "sub" => @space,
        "cnf" => %{"kid" => jkt},
        "iat" => @now,
        "exp" => @now + 600,
        "jti" => "j"
      }

      {:ok, jwt} = Exosphere.ATProto.OAuth.JWS.sign(ctx.authority, header, payload)

      assert {:error, :invalid_kid} =
               Credential.verify(jwt, did_document(@authority, ctx.authority))
    end
  end

  # -- request options reach the transport ----------------------------------

  test "get_delegation_token hands the caller's timeout to the transport", ctx do
    delegation = delegation_jwt(ctx)
    Process.put(:get_response, {:ok, %{status: 200, headers: [], body: %{"token" => delegation}}})

    assert {:ok, ^delegation} =
             Credential.get_delegation_token(@pds, @space,
               headers: [{"authorization", "Bearer tok"}],
               timeout: 1_500,
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_get)
    assert opts[:timeout] == 1_500
    assert {"authorization", "Bearer tok"} in opts[:headers]
  end

  test "authorize_space_sync hands the caller's timeout to the transport", ctx do
    delegation = delegation_jwt(ctx)
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok, %{status: 200, headers: [], body: %{"credential" => credential}}}
    )

    assert {:ok, _} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               timeout: 1_500,
               follow_redirects: false,
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    assert opts[:timeout] == 1_500
    assert opts[:follow_redirects] == false

    # The exchange's own options are not the caller's to displace.
    assert opts[:json]["space"] == @space
    assert opts[:json]["delegationToken"] == delegation
  end

  test "authorize_space_sync does not forward caller headers onto the unauthenticated exchange",
       ctx do
    delegation = delegation_jwt(ctx)
    credential = credential_jwt(ctx, ctx.key)

    Process.put(
      :post_response,
      {:ok, %{status: 200, headers: [], body: %{"credential" => credential}}}
    )

    assert {:ok, _} =
             Credential.authorize_space_sync(@space_host, @space, delegation,
               key: ctx.key,
               headers: [{"authorization", "Bearer not-this-one"}],
               http: RecordingHTTP
             )

    {_url, opts} = Process.get(:last_post)
    assert :error = find_header(opts[:headers], "authorization")
    assert opts[:json]["delegationToken"] == delegation
  end

  # The mocks above prove the option is in the list; this proves it reaches
  # the socket. Against a server that accepts and never answers, a dropped
  # `:timeout` waits out the 30s default instead of the 100ms asked for.
  @tag timeout: 5_000
  test "a configured timeout reaches the transport, not just the option list" do
    {:ok, listen} = :gen_tcp.listen(0, [:inet, :binary, {:active, false}])
    {:ok, port} = :inet.port(listen)

    {:ok, _server} =
      Task.start_link(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 4_000)
        :gen_tcp.recv(sock, 0, 4_000)
        Process.sleep(4_000)
      end)

    started = System.monotonic_time(:millisecond)

    assert {:error, :timeout} =
             Credential.get_delegation_token("http://127.0.0.1:#{port}", @space, timeout: 100)

    assert System.monotonic_time(:millisecond) - started < 2_000
    :gen_tcp.close(listen)
  end

  defp signed_credential(jwk, key, opts) do
    {:ok, jwt} =
      Token.sign(
        :credential,
        [iss: @authority, sub: @space, key_id: key.did_key, iat: @now] ++ opts,
        jwk
      )

    jwt
  end

  defp sig_key do
    {:ok, key} = HttpSignature.generate_key()
    key
  end

  defp find_header(headers, name) do
    case List.keyfind(headers || [], name, 0) do
      {^name, value} -> {:ok, value}
      _ -> :error
    end
  end

  # The account key under `#atproto`, plus any `{fragment, jwk}` the test
  # wants the authority to publish alongside it.
  defp did_document(did, jwk, extra \\ []) do
    methods =
      [verification_method(did, "#atproto", jwk)] ++
        Enum.map(extra, fn {fragment, key} -> verification_method(did, fragment, key) end)

    {:ok, doc} =
      Document.parse(%{
        "id" => did,
        "verificationMethod" => methods,
        "service" => [
          %{
            "id" => did <> "#atproto_pds",
            "type" => "AtprotoPersonalDataServer",
            "serviceEndpoint" => @pds
          }
        ]
      })

    doc
  end

  defp verification_method(did, fragment, jwk) do
    {:ok, public_key, :secp256k1} = JWK.to_public_key(JWK.to_public(jwk))

    %{
      "id" => did <> fragment,
      "type" => "Multikey",
      "controller" => did,
      "publicKeyMultibase" => "z" <> Base58.encode(<<0xE7, 0x01, public_key::binary>>)
    }
  end
end
