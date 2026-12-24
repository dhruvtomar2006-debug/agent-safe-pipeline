import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  approvalDirectory,
  loopbackGateway,
  openApprovalChannel,
  runLocalApproval,
} from "../../src/cli/LocalApproval.js";
import {
  newPolicyKeyPem,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
  starterPolicy,
} from "../../src/edge/PolicyBundle.js";
import { Gateway, OWN_POLICY_HELD_FOR_APPROVAL } from "../../src/gateway/Gateway.js";
import { LOCAL_TENANT_ID } from "../../src/gateway/GatewayConfig.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { GatewayHttpServer } from "../../src/http/GatewayHttpServer.js";
import { verifyAuditChain } from "../../src/verify/VerifyAuditChain.js";
import {
  collectedIo,
  fakeProcess,
  LOOPBACK_ORIGIN,
  testConfig,
  UpstreamDouble,
  type CollectedIo,
} from "../support/GatewayHarness.js";

/**
 * Local approval of your own policy's holds (`agentsafe approve`, `deny`):
 * the operator's answer, given on this machine, through the gateway's
 * loopback route and a token only the gateway's user can read. An approval
 * runs exactly the held request once, on a local single-use grant bound to
 * its intent; a denial runs nothing; every answer is chained as a local
 * approval and is never claimed as Presence or a verified person.
 */
const routes = {
  version: 1,
  interception: { routes: [{ path: "/orders", action: "orders.create", methods: ["POST"] }] },
};

const directory = mkdtempSync(join(tmpdir(), "local-approval-"));
const operator = policySigningKey(newPolicyKeyPem());
const jwksFile = join(directory, "policy.jwks.json");
writeFileSync(jwksFile, JSON.stringify(policyJwks(operator)));
const bundleFile = join(directory, "policy.jws");
writeFileSync(
  bundleFile,
  signPolicy({
    policy: readPolicyFile(starterPolicy()),
    key: operator,
    orgId: LOCAL_TENANT_ID,
    issuedAt: Date.now() / 1_000 - 60,
    days: 1,
  }).token,
);

function post(amountMinor: number, reference: string): InterceptedRequest {
  return {
    method: "POST",
    path: "/orders",
    search: "",
    headers: { host: "gateway.example", "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ amount_minor: amountMinor, reference }), "utf8"),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  };
}

const TOKEN = "synthetic-local-approval-token-0001";

describe("local approval of your own policy's holds", () => {
  const upstream = new UpstreamDouble();
  const opened: { gateway: Gateway; server: GatewayHttpServer }[] = [];
  let offset = 0;
  const clock = (): number => Date.now() + offset;

  async function start(
    options: { own?: boolean; approvable?: boolean } = {},
  ): Promise<{ gateway: Gateway; io: CollectedIo; origin: string }> {
    const own = options.own ?? true;
    const env = {};
    const io = collectedIo();
    const gateway = await Gateway.create(
      testConfig(upstream.baseUrl, {
        env,
        file: routes,
        flags: own
          ? { mode: "enforcement", policyBundle: bundleFile, trustJwks: jwksFile }
          : { mode: "enforcement" },
      }),
      { env, io, version: "0.0.0-test", clock },
    );
    if (own && options.approvable !== false) gateway.allowLocalApproval(TOKEN);
    const server = new GatewayHttpServer(gateway);
    const { port } = await server.listen(0, "127.0.0.1");
    opened.push({ gateway, server });
    return { gateway, io, origin: `${LOOPBACK_ORIGIN}:${String(port)}` };
  }

  async function hold(gateway: Gateway, amountMinor: number, reference: string) {
    const answer = await gateway.govern(post(amountMinor, reference), "orders.create");
    return {
      status: answer.status,
      body: JSON.parse(answer.body.toString("utf8")) as Record<string, unknown>,
    };
  }

  async function answer(
    origin: string,
    holdId: string,
    action: "approve" | "deny",
    options: { token?: string; who?: unknown } = {},
  ) {
    const response = await fetch(`${origin}/_agentsafe/v1/escalations/${holdId}/${action}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${options.token ?? TOKEN}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        approver: "who" in options ? options.who : "synthetic-operator",
      }),
    });
    const text = await response.text();
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse(text) as Record<string, unknown>;
    } catch {
      body = { text };
    }
    return {
      status: response.status,
      execution: response.headers.get("agentsafe-execution"),
      state: response.headers.get("agentsafe-state"),
      body,
    };
  }

  function chained(io: CollectedIo, event: string): Record<string, unknown>[] {
    return io.out
      .filter((line) => line.includes(`"event":"${event}"`))
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  }

  beforeAll(async () => {
    await upstream.start();
  });
  afterAll(async () => {
    for (const { gateway, server } of opened) {
      await server.close(10);
      await gateway.close();
    }
    await upstream.stop();
  });

  it("holds an ESCALATE under a hold id the operator can answer, and names no Decionis approval", async () => {
    const { gateway } = await start();
    const held = await hold(gateway, 50_000, "r-held");
    expect(held.status).toBe(202);
    expect(held.body).toMatchObject({
      verdict: "ESCALATE",
      execution: "HELD",
      escalation: null,
      hold_id: held.body["intent_id"],
      resume: `/_agentsafe/v1/escalations/${String(held.body["intent_id"])}`,
      resume_token: expect.any(String),
      detail: OWN_POLICY_HELD_FOR_APPROVAL,
    });
    expect(JSON.stringify(held.body)).not.toMatch(/Decionis|Presence/);
  });

  it("runs an approved hold exactly once, and refuses a second answer and a resume", async () => {
    const { gateway, io, origin } = await start();
    const held = await hold(gateway, 50_000, "r-approve");
    const id = String(held.body["hold_id"]);
    const before = upstream.seen.length;
    const approved = await answer(origin, id, "approve");
    expect(approved).toMatchObject({ execution: "FORWARDED" });
    expect(upstream.seen.length - before).toBe(1);
    expect(upstream.seen.at(-1)?.body).toContain("r-approve");

    const again = await answer(origin, id, "approve");
    expect(again).toMatchObject({
      status: 409,
      execution: "NOT_FORWARDED",
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"], decision: "APPROVED" },
    });
    const resumed = await gateway.resume(id, String(held.body["resume_token"]));
    expect(resumed.status).toBe(409);
    expect(upstream.seen.length - before).toBe(1);

    expect(chained(io, "LOCAL_APPROVAL").at(-1)).toMatchObject({
      hold_id: id,
      intent_id: id,
      intent_hash: held.body["intent_hash"],
      decision: "APPROVED",
      approver: "synthetic-operator",
      approver_kind: "LOCAL_OPERATOR",
      verified: false,
      decided_at: expect.stringMatching(/^\d{4}-\d\d-\d\dT/),
    });
    // The run is on a local grant, consumed once, and finalized in the evidence.
    expect(chained(io, "EDGE_EXECUTION_FINALIZED").at(-1)).toMatchObject({ intent_id: id });
    expect(io.out.join("\n")).not.toMatch(/"provider":"presence"|humanApproval/);
    expect(verifyAuditChain(io.out).ok).toBe(true);
  });

  it("refuses a denied hold, runs nothing, and refuses an approval after it", async () => {
    const { gateway, io, origin } = await start();
    const escalated = await hold(gateway, 60_000, "r-deny");
    const id = String(escalated.body["hold_id"]);
    const before = upstream.seen.length;
    const denied = await answer(origin, id, "deny", { who: "synthetic second operator" });
    expect(denied).toMatchObject({
      status: 403,
      state: "BLOCK",
      execution: "NOT_FORWARDED",
      body: { verdict: "BLOCK", reason_codes: ["LOCAL_APPROVAL_DENIED"] },
    });
    const approved = await answer(origin, id, "approve");
    expect(approved).toMatchObject({
      status: 409,
      body: { reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"], decision: "DENIED" },
    });
    expect(upstream.seen.length - before).toBe(0);
    expect(chained(io, "LOCAL_APPROVAL").at(-1)).toMatchObject({
      decision: "DENIED",
      approver: "synthetic second operator",
      verified: false,
    });
    expect(verifyAuditChain(io.out).ok).toBe(true);
  });

  it("refuses an approval after the hold has lapsed", async () => {
    const { gateway, origin } = await start();
    const held = await hold(gateway, 70_000, "r-lapsed");
    const id = String(held.body["hold_id"]);
    const before = upstream.seen.length;
    offset = 24 * 60 * 60 * 1_000;
    try {
      const approved = await answer(origin, id, "approve");
      expect(approved).toMatchObject({
        status: 404,
        body: { reason_codes: ["ESCALATION_NOT_HELD"] },
      });
    } finally {
      offset = 0;
    }
    expect(upstream.seen.length - before).toBe(0);
  });

  it("covers only the held intent: a changed request is a new hold, and stays held", async () => {
    const { gateway, origin } = await start();
    const first = await hold(gateway, 50_000, "r-first");
    const changed = await hold(gateway, 50_001, "r-first");
    expect(changed.body["hold_id"]).not.toBe(first.body["hold_id"]);
    expect(changed.body["intent_hash"]).not.toBe(first.body["intent_hash"]);
    const before = upstream.seen.length;
    await answer(origin, String(first.body["hold_id"]), "approve");
    expect(upstream.seen.length - before).toBe(1);
    expect(upstream.seen.at(-1)?.body).toContain('"amount_minor":50000');
    // The changed request is still held, waiting for its own answer.
    const still = await gateway.resume(
      String(changed.body["hold_id"]),
      String(changed.body["resume_token"]),
    );
    expect(still.status).toBe(202);
    expect(upstream.seen.length - before).toBe(1);
  });

  it("refuses a wrong token, a nameless answer, and an answer without your own policy", async () => {
    const own = await start();
    const held = await hold(own.gateway, 80_000, "r-guard");
    const id = String(held.body["hold_id"]);
    expect(await answer(own.origin, id, "approve", { token: "wrong" })).toMatchObject({
      status: 401,
    });
    expect(await answer(own.origin, id, "approve", { who: "" })).toMatchObject({
      status: 400,
    });
    expect(await answer(own.origin, id, "approve", { who: 7 })).toMatchObject({
      status: 400,
    });

    const demo = await start({ own: false });
    expect(() => demo.gateway.allowLocalApproval(TOKEN)).toThrow("LOCAL_APPROVAL_REFUSED");
    expect(await answer(demo.origin, id, "approve")).toMatchObject({ status: 409 });
    expect((await demo.gateway.decideLocally(id, "APPROVE", "x")).status).toBe(409);
  });

  it("keeps nothing to approve when no operator can answer here", async () => {
    const { gateway } = await start({ approvable: false });
    const held = await hold(gateway, 90_000, "r-none");
    expect(held.body).toMatchObject({ hold_id: null, resume: null, resume_token: null });
  });

  it("is reached by agentsafe approve and deny through the channel file", async () => {
    const { gateway, origin } = await start({ approvable: false });
    const port = Number(new URL(origin).port);
    const io = fakeProcess({ env: { AGENTSAFE_HOME: "/state" }, fetch });
    const channel = openApprovalChannel(io, "127.0.0.1", port);
    gateway.allowLocalApproval(channel.token);
    const file = join(approvalDirectory(io), `${String(port)}.json`);
    expect(io.stored.get(file)?.mode).toBe(0o600);
    expect(JSON.parse(io.stored.get(file)?.text ?? "{}")).toEqual({
      gateway: `${LOOPBACK_ORIGIN}:${String(port)}`,
      token: channel.token,
    });

    const first = await hold(gateway, 50_000, "r-cli-approve");
    const before = upstream.seen.length;
    await runLocalApproval(io, [String(first.body["hold_id"]), "--as", "synthetic-cli"], "approve");
    expect(io.exits.at(-1)).toBe(0);
    expect(io.out.at(-1)).toContain("Approved by synthetic-cli");
    expect(io.out.at(-1)).toContain("ran once");
    expect(upstream.seen.length - before).toBe(1);

    await runLocalApproval(io, [String(first.body["hold_id"]), "--json"], "approve");
    expect(io.exits.at(-1)).toBe(1);
    expect(JSON.parse(io.out.at(-1) ?? "{}")).toMatchObject({
      event: "LOCAL_APPROVAL_ANSWERED",
      status: 409,
      reason_codes: ["LOCAL_APPROVAL_ALREADY_DECIDED"],
    });

    const second = await hold(gateway, 50_000, "r-cli-deny");
    await runLocalApproval(io, [String(second.body["hold_id"]), "--port", String(port)], "deny");
    expect(io.exits.at(-1)).toBe(0);
    expect(io.out.at(-1)).toContain("nothing ran");

    channel.close();
    expect(io.stored.has(file)).toBe(false);
    await runLocalApproval(io, [String(second.body["hold_id"])], "approve");
    expect(io.exits.at(-1)).toBe(2);
    expect(io.err.at(-1)).toContain("LOCAL_APPROVAL_NO_GATEWAY");
  });
});

describe("agentsafe approve and deny: refusals before any gateway is asked", () => {
  const HOLD = "11111111-1111-4111-8111-111111111111";

  it.each([
    [[], "hold-id"],
    [["not-a-uuid"], "hold-id"],
    [[HOLD, HOLD], "hold-id"],
    [[HOLD, "--as", "bad\nname"], "as"],
    [[HOLD, "--port", "0"], "port"],
  ])("refuses %j", async (argv, option) => {
    const io = fakeProcess({ env: { AGENTSAFE_HOME: "/state" } });
    await runLocalApproval(io, argv, "approve");
    expect(io.exits).toEqual([2]);
    expect(JSON.parse(io.err[0] ?? "{}")).toMatchObject({
      event: "LOCAL_APPROVAL_ARGUMENTS_INVALID",
      option,
    });
  });

  it("names the ports when several gateways can be answered, and a broken file as none", async () => {
    const io = fakeProcess({
      env: { AGENTSAFE_HOME: "/state" },
      files: {
        "/state/approvals/8080.json": '{"gateway":"http://127.0.0.1:8080","token":"a"}',
        "/state/approvals/8081.json": '{"gateway":"http://198.51.100.1:8081","token":"b"}',
      },
    });
    await runLocalApproval(io, [HOLD], "approve");
    expect(JSON.parse(io.err[0] ?? "{}")).toMatchObject({
      event: "LOCAL_APPROVAL_GATEWAY_AMBIGUOUS",
      ports: [8080, 8081],
    });
    // A channel that names anything but loopback is not one.
    await runLocalApproval(io, [HOLD, "--port", "8081"], "approve");
    expect(JSON.parse(io.err[1] ?? "{}")).toMatchObject({ event: "LOCAL_APPROVAL_NO_GATEWAY" });
    // Nothing listening: said so, exit 1.
    const quiet = fakeProcess({
      env: { AGENTSAFE_HOME: "/state" },
      files: { "/state/approvals/9.json": '{"gateway":"http://127.0.0.1:9","token":"a"}' },
    });
    await runLocalApproval(quiet, [HOLD], "deny");
    expect(quiet.exits).toEqual([1]);
    expect(JSON.parse(quiet.err[0] ?? "{}")).toMatchObject({ event: "LOCAL_APPROVAL_NO_GATEWAY" });
  });

  it("asks the listener's loopback address, or 127.0.0.1 for any other", () => {
    expect(loopbackGateway("127.0.0.1", 8080)).toBe("http://127.0.0.1:8080");
    expect(loopbackGateway("::1", 8080)).toBe("http://[::1]:8080");
    expect(loopbackGateway("0.0.0.0", 8080)).toBe("http://127.0.0.1:8080");
    expect(loopbackGateway("::", 8080)).toBe("http://127.0.0.1:8080");
  });
});
