import type * as Jose from "jose";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AppError } from "@/server/lib/errors";
import { responseForAppError } from "@/server/lib/http-errors";

const { workerEnv, jwksState, rateLimitMock } = vi.hoisted(() => ({
  workerEnv: {} as Record<string, unknown>,
  jwksState: {
    resolver: null as ReturnType<typeof createLocalJWKSet> | null,
  },
  rateLimitMock: vi.fn(async () => ({ success: true })),
}));

vi.mock("cloudflare:workers", () => ({ env: workerEnv }));
vi.mock("jose", async (importOriginal) => {
  const actual = await importOriginal<typeof Jose>();
  return {
    ...actual,
    createRemoteJWKSet: () => {
      return (...args: Parameters<ReturnType<typeof createLocalJWKSet>>) => {
        if (!jwksState.resolver) throw new Error("JWKS not initialized");
        return jwksState.resolver(...args);
      };
    },
  };
});
vi.mock("./delegated", () => ({
  resolveSharedWorkspaceContext: vi.fn(
    async (userId: string, email: string) => ({
      userId,
      userEmail: email,
      emailVerified: true,
      organizationId: "shared-workspace",
      role: "owner" as const,
    }),
  ),
}));

import { resolveCloudflareAccessContext } from "./cloudflareAccess";

const TEAM_DOMAIN = "https://takepartco.cloudflareaccess.com";
const POLICY_AUD = "test-policy-aud";
let privateKey: CryptoKey;

beforeAll(async () => {
  const { publicKey, privateKey: priv } = await generateKeyPair("RS256");
  privateKey = priv;
  const jwk = await exportJWK(publicKey);
  jwk.kid = "test-key-1";
  jwksState.resolver = createLocalJWKSet({ keys: [jwk] });
});

beforeEach(() => {
  rateLimitMock.mockReset();
  rateLimitMock.mockResolvedValue({ success: true });
  Object.assign(workerEnv, {
    TEAM_DOMAIN,
    POLICY_AUD,
    ACCESS_RATE_LIMIT: { limit: rateLimitMock },
  });
});

async function signAccessJwt(claims: {
  sub?: string;
  email?: string;
  iss?: string;
  aud?: string;
}) {
  return new SignJWT({ email: claims.email ?? "trey@takepart.co" })
    .setProtectedHeader({ alg: "RS256", kid: "test-key-1" })
    .setSubject(claims.sub ?? "user_123")
    .setIssuer(claims.iss ?? TEAM_DOMAIN)
    .setAudience(claims.aud ?? POLICY_AUD)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
}

describe("resolveCloudflareAccessContext", () => {
  it("classifies a malformed JWT as UNAUTHENTICATED without crashing decodeJwt", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await expect(
        resolveCloudflareAccessContext(
          new Headers({ "cf-access-jwt-assertion": "not-a-jwt" }),
        ),
      ).rejects.toMatchObject({ code: "UNAUTHENTICATED" });

      expect(errorSpy).toHaveBeenCalledWith(
        "Cloudflare Access token verification failed:",
        expect.anything(),
        { expectedIssuer: TEAM_DOMAIN, tokenIssuer: undefined },
      );
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("logs expected and actual issuer when TEAM_DOMAIN mismatches", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const token = await signAccessJwt({
        iss: "https://wrong-team.cloudflareaccess.com",
      });
      await expect(
        resolveCloudflareAccessContext(
          new Headers({ "cf-access-jwt-assertion": token }),
        ),
      ).rejects.toMatchObject({ code: "AUTH_CONFIG_MISSING" });

      expect(errorSpy).toHaveBeenCalledWith(
        "Cloudflare Access token verification failed:",
        expect.anything(),
        {
          expectedIssuer: TEAM_DOMAIN,
          tokenIssuer: "https://wrong-team.cloudflareaccess.com",
        },
      );
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("enforces ACCESS_RATE_LIMIT unless skipAccessRateLimit is set", async () => {
    const token = await signAccessJwt({});
    const headers = new Headers({ "cf-access-jwt-assertion": token });
    rateLimitMock.mockResolvedValue({ success: false });

    await expect(resolveCloudflareAccessContext(headers)).rejects.toMatchObject(
      { code: "RATE_LIMITED" },
    );
    expect(rateLimitMock).toHaveBeenCalledWith({ key: "user_123" });

    rateLimitMock.mockClear();
    await expect(
      resolveCloudflareAccessContext(headers, { skipAccessRateLimit: true }),
    ).resolves.toMatchObject({
      userId: "user_123",
      userEmail: "trey@takepart.co",
      organizationId: "shared-workspace",
    });
    expect(rateLimitMock).not.toHaveBeenCalled();
  });
});

describe("responseForAppError", () => {
  it("maps RATE_LIMITED to 429 with Retry-After", async () => {
    const response = responseForAppError(
      new AppError("RATE_LIMITED", "Rate limit exceeded."),
      "fallback",
    );
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe("60");
    expect(await response.text()).toBe("Rate limit exceeded.");
  });
});
