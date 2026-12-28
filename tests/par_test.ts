import { assert, assertEquals, assertNotEquals, assertRejects } from "@std/assert";
import { compactVerify, importJWK } from "@panva/jose";
import { CustomResolver, MemoryStorage, OAuthClient, Session } from "../mod.ts";

Deno.test("strict PAR binds the authorization code to the DPoP key", async () => {
  const cert = await Deno.readTextFile(new URL("fixtures/loopback-cert.pem", import.meta.url));
  const key = await Deno.readTextFile(new URL("fixtures/loopback-key.pem", import.meta.url));
  const did = "did:plc:abcdefghijklmnopqrstuvwx";
  const requestUri = "urn:ietf:params:oauth:request_uri:fixture";
  const proofs: Array<{ jwk: JsonWebKey; jti: string; nonce?: string }> = [];
  let revoked = false;
  let parBody: URLSearchParams | undefined;
  let parError: string | undefined;
  const server = Deno.serve({
    hostname: "127.0.0.1",
    port: 0,
    cert,
    key,
    onListen() {},
  }, async (request): Promise<Response> => {
    const { pathname } = new URL(request.url);
    if (pathname === "/.well-known/oauth-protected-resource") {
      return Response.json({ authorization_servers: [origin] });
    }
    if (pathname === "/.well-known/oauth-authorization-server") {
      return Response.json({
        issuer: origin,
        authorization_endpoint: origin + "/oauth/authorize",
        revocation_endpoint: origin + "/oauth/revoke",
        token_endpoint: origin + "/oauth/token",
        pushed_authorization_request_endpoint: origin + "/strict/par",
      });
    }
    if (pathname !== "/strict/par" && pathname !== "/oauth/token" && pathname !== "/oauth/revoke") {
      return new Response(null, { status: 404 });
    }

    const dpop = request.headers.get("DPoP");
    if (!dpop) {
      return Response.json({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof required",
      }, { status: 400 });
    }
    const header = JSON.parse(new TextDecoder().decode(
      Uint8Array.fromBase64(dpop.split(".")[0]!, { alphabet: "base64url" }),
    ));
    const { jwk } = header;
    assertEquals(jwk.d, undefined);
    const { protectedHeader, payload } = await compactVerify(dpop, await importJWK(jwk, "ES256"), {
      algorithms: ["ES256"],
    });
    const claims = JSON.parse(new TextDecoder().decode(payload));
    assertEquals(protectedHeader.typ, "dpop+jwt");
    assertEquals(request.method, "POST");
    assertEquals(claims.htm, request.method);
    assertEquals(claims.htu, request.url);
    assertEquals(claims.ath, undefined);
    assert(typeof claims.jti === "string" && claims.jti.length > 0);
    assert(Math.abs(claims.iat - Math.floor(Date.now() / 1000)) < 30);
    proofs.push({ jwk, jti: claims.jti, nonce: claims.nonce });
    const body = new URLSearchParams(await request.text());

    if (pathname === "/strict/par") {
      if (parError) {
        return Response.json({ error: parError }, {
          status: 400,
          headers: { "DPoP-Nonce": "next-nonce" },
        });
      }
      if (!parBody) {
        parBody = body;
        return Response.json({ error: "use_dpop_nonce" }, {
          status: 400,
          headers: { "DPoP-Nonce": "par-challenge" },
        });
      }
      assertEquals(body.toString(), parBody.toString());
      assertEquals(claims.nonce, "par-challenge");
      return Response.json({ request_uri: requestUri, expires_in: 60 }, {
        status: 201,
        headers: { "DPoP-Nonce": "token-nonce" },
      });
    }

    if (pathname === "/oauth/revoke") {
      assertEquals(jwk, proofs[0]!.jwk);
      assertEquals(body.get("token"), "fixture-refresh");
      assertEquals(body.get("client_id"), "https://client.example/client-metadata.json");
      if (claims.nonce !== "revoke-challenge") {
        return Response.json({ error: "use_dpop_nonce" }, {
          status: 400,
          headers: { "DPoP-Nonce": "revoke-challenge" },
        });
      }
      revoked = true;
      return new Response(null);
    }

    assertEquals(claims.nonce, "token-nonce");
    assertEquals(jwk, proofs[0]!.jwk);
    assertEquals(body.get("code"), "fixture-code");
    const verifier = body.get("code_verifier");
    assert(verifier);
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    assertEquals(
      new Uint8Array(hash).toBase64({ alphabet: "base64url", omitPadding: true }),
      parBody?.get("code_challenge"),
    );
    return Response.json({
      refresh_token: "fixture-refresh",
      access_token: "fixture-token",
      token_type: "DPoP",
      scope: "atproto",
      expires_in: 3600,
      sub: did,
    });
  });

  const origin = `https://127.0.0.1:${server.addr.port}`;
  const transport = Deno.createHttpClient({ caCerts: [cert] });
  const fetch = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    assertEquals(new URL(input.toString()).origin, origin);
    return fetch(input, { ...init, client: transport });
  };
  try {
    const config = {
      clientId: "https://client.example/client-metadata.json",
      redirectUri: "https://client.example/oauth/callback",
      storage: new MemoryStorage(),
      handleResolver: new CustomResolver(() => Promise.resolve({ did, pdsUrl: origin })),
    };
    const authorization = await new OAuthClient(config).authorize("alice.example", {
      state: "fixture-state",
    });
    assertEquals(authorization.searchParams.get("request_uri"), requestUri);
    assertEquals(parBody?.get("state"), "fixture-state");
    assertEquals(parBody?.get("login_hint"), "alice.example");

    const { session } = await new OAuthClient(config).callback(
      new URLSearchParams({
        code: "fixture-code",
        state: "fixture-state",
        iss: origin,
      }),
    );
    assertEquals(session.did, did);
    assertEquals(proofs.length, 3);
    assertEquals(proofs[0]!.nonce, undefined);
    assertEquals(proofs[0]!.jwk, proofs[1]!.jwk);
    assertNotEquals(proofs[0]!.jti, proofs[1]!.jti);
    assertNotEquals(proofs[1]!.jti, proofs[2]!.jti);
    assertEquals(await config.storage.get("pkce:fixture-state"), null);

    parError = "use_dpop_nonce";
    await assertRejects(
      () => new OAuthClient(config).authorize("alice.example", { state: "failed-state" }),
      Error,
      "use_dpop_nonce",
    );
    assertEquals(proofs.length, 5);
    assertNotEquals(proofs[3]!.jwk, proofs[0]!.jwk);
    assertEquals(proofs[4]!.nonce, "next-nonce");
    assertEquals(await config.storage.get("pkce:failed-state"), null);

    parError = "invalid_request";
    await assertRejects(
      () => new OAuthClient(config).authorize("alice.example"),
      Error,
      "invalid_request",
    );
    assertEquals(proofs.length, 6);

    const client = new OAuthClient(config);
    await client.store(did, Session.fromJSON(session.toJSON()));
    await client.signOut(did, await client.restore(did));
    assertEquals(await config.storage.get("session:" + did), null);
    assert(revoked);
    assertEquals(proofs.length, 8);
    assertNotEquals(proofs[6]!.jti, proofs[7]!.jti);
  } finally {
    globalThis.fetch = fetch;
    transport.close();
    await server.shutdown();
  }
});
