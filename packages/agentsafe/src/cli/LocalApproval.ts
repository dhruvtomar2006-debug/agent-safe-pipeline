import { randomBytes } from "node:crypto";
import { userInfo } from "node:os";
import { join } from "node:path";
import { ArgumentError, optionPort, optionValue, parseArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { credentialsDirectory } from "./Credentials.js";

/**
 * How `agentsafe approve` and `deny` reach a gateway running your own
 * policy on this machine. When `agentsafe proxy` starts on your own policy,
 * it makes a token and writes it, with the gateway's loopback address, to a
 * file in AgentSafe's own directory that only its user can read
 * (`approvals/<port>.json`, mode `0600`, in a `0700` directory). The
 * command reads that file and asks the gateway's loopback route with the
 * token; the gateway answers only a loopback peer that presents it. A new
 * start makes a new token, and a stop removes the file.
 *
 * Why a loopback route and not a shared directory the gateway watches: the
 * answer is synchronous (the operator sees the action run once, or why it
 * was refused, in the same command), the hold, the grant and the replay
 * store stay in the one process that holds them, and nothing polls or
 * races a file watcher. The file is the same protection either way: what
 * proves an approver is that they could read a file only this machine's
 * user can read, so an agent running as that same user could read it too.
 */

/** One running gateway's approval channel, as its file holds it. */
export interface ApprovalChannel {
  readonly gateway: string;
  readonly token: string;
}

const APPROVE_ARGUMENTS = { valued: ["as", "port"], flags: ["json"] } as const;
const HOLD_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const APPROVER = /^[\w .@+-]{1,128}$/;

/** Where the channels live: `approvals/` beside the stored login. */
export function approvalDirectory(io: CliProcess): string {
  return join(credentialsDirectory(io), "approvals");
}

function channelFile(io: CliProcess, port: number): string {
  return join(approvalDirectory(io), `${String(port)}.json`);
}

/** The loopback address the command asks: the listener's own when it is loopback, else 127.0.0.1. */
export function loopbackGateway(host: string, port: number): string {
  const loopback = host === "::1" || host === "[::1]" || /^127(?:\.\d{1,3}){3}$/.test(host);
  const named = host === "::1" ? "[::1]" : host;
  return `http://${loopback ? named : "127.0.0.1"}:${String(port)}`;
}

/**
 * Opens the channel for a gateway that listens on `port`: a new token,
 * written where only this user can read it. Returns the token for the
 * gateway to compare, and how to close the channel again.
 */
export function openApprovalChannel(
  io: CliProcess,
  host: string,
  port: number,
): { readonly token: string; close(): void } {
  const token = randomBytes(32).toString("base64url");
  const file = channelFile(io, port);
  io.files.mkdir(approvalDirectory(io));
  // A file left by an earlier start is replaced, never written through.
  io.files.remove(file);
  const text = `${JSON.stringify({ gateway: loopbackGateway(host, port), token })}\n`;
  if (io.files.create === undefined) io.files.write(file, text, 0o600);
  else io.files.create(file, text);
  return {
    token,
    close: () => {
      const current = io.files.read(file);
      // Only this start's file: a later start on the same port owns it now.
      if (current !== null && current.includes(token)) io.files.remove(file);
    },
  };
}

function readChannel(io: CliProcess, file: string): ApprovalChannel | null {
  const text = io.files.read(file);
  if (text === null) return null;
  try {
    const parsed = JSON.parse(text) as Partial<ApprovalChannel>;
    if (typeof parsed.gateway !== "string" || typeof parsed.token !== "string") return null;
    if (!/^http:\/\/(?:127(?:\.\d{1,3}){3}|\[::1\]):\d{1,5}$/.test(parsed.gateway)) return null;
    return { gateway: parsed.gateway, token: parsed.token };
  } catch {
    return null;
  }
}

/** The person at this terminal, as the operating system names them; never verified. */
function osUser(): string {
  try {
    const name = userInfo().username;
    return APPROVER.test(name) ? name : "local-operator";
  } catch {
    return "local-operator";
  }
}

/**
 * `agentsafe approve <hold-id>` and `agentsafe deny <hold-id>`: answer a
 * hold of your own policy on the gateway running on this machine. An
 * approval runs the held action once; a denial refuses it. Either is
 * chained as a local approval naming who answered: the operating-system
 * user, or `--as <name>`. It is the operator's word, not a verified person.
 */
export async function runLocalApproval(
  io: CliProcess,
  argv: readonly string[],
  answer: "approve" | "deny",
): Promise<void> {
  const refuse = (event: string, detail: Record<string, unknown>, code = 2): void => {
    io.stderr(`${JSON.stringify({ event, ...detail })}\n`);
    io.exit(code);
  };
  let holdId: string;
  let approver: string;
  let port: number | undefined;
  let json: boolean;
  try {
    const parsed = parseArguments(argv, APPROVE_ARGUMENTS);
    if (parsed.positionals.length !== 1) throw new ArgumentError("VALUE_INVALID", "hold-id");
    holdId = (parsed.positionals[0] ?? "").toLowerCase();
    if (!HOLD_ID.test(holdId)) throw new ArgumentError("VALUE_INVALID", "hold-id");
    approver = optionValue(parsed, "as") ?? osUser();
    if (!APPROVER.test(approver)) throw new ArgumentError("VALUE_INVALID", "as");
    port = optionPort(parsed, "port");
    json = parsed.options.get("json") === true;
  } catch (error) {
    const failed = error as ArgumentError;
    refuse("LOCAL_APPROVAL_ARGUMENTS_INVALID", { code: failed.code, option: failed.option });
    return;
  }
  const directory = approvalDirectory(io);
  let file: string;
  if (port !== undefined) {
    file = channelFile(io, port);
  } else {
    const names = (io.files.list(directory) ?? []).filter((name) => /^\d{1,5}\.json$/.test(name));
    if (names.length !== 1) {
      refuse(
        names.length === 0 ? "LOCAL_APPROVAL_NO_GATEWAY" : "LOCAL_APPROVAL_GATEWAY_AMBIGUOUS",
        names.length === 0
          ? {
              detail:
                "no gateway on your own policy is running here; local approval answers only agentsafe proxy --policy-bundle, never a Decionis deployment",
            }
          : {
              detail: "several gateways on your own policy are running; name one with --port",
              ports: names.map((name) => Number(name.slice(0, -5))),
            },
      );
      return;
    }
    file = join(directory, names[0] as string);
  }
  const channel = readChannel(io, file);
  if (channel === null) {
    refuse("LOCAL_APPROVAL_NO_GATEWAY", { file });
    return;
  }
  let status: number;
  let state: string | null;
  let execution: string | null;
  let reasonCodes: unknown;
  try {
    const response = await io.fetch(
      `${channel.gateway}/_agentsafe/v1/escalations/${holdId}/${answer}`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${channel.token}`, "content-type": "application/json" },
        body: JSON.stringify({ approver }),
      },
    );
    status = response.status;
    state = response.headers.get("agentsafe-state");
    execution = response.headers.get("agentsafe-execution");
    // A forwarded answer is the service's own and is not printed; the gateway's own is JSON.
    const own = (response.headers.get("content-type") ?? "").startsWith("application/json");
    const body =
      execution === "FORWARDED" || !own
        ? {}
        : ((await response.json().catch(() => ({}))) as Record<string, unknown>);
    reasonCodes = body["reason_codes"] ?? (body["code"] === undefined ? [] : [body["code"]]);
  } catch {
    refuse(
      "LOCAL_APPROVAL_NO_GATEWAY",
      { gateway: channel.gateway, detail: "nothing answered" },
      1,
    );
    return;
  }
  const summary = {
    event: answer === "approve" ? "LOCAL_APPROVAL_ANSWERED" : "LOCAL_DENIAL_ANSWERED",
    hold_id: holdId,
    approver,
    status,
    state,
    execution,
    reason_codes: reasonCodes,
  };
  const ran = answer === "approve" && execution === "FORWARDED";
  const denied = answer === "deny" && status === 403 && state === "BLOCK";
  if (json) {
    io.stdout(`${JSON.stringify(summary)}\n`);
  } else if (ran) {
    io.stdout(`Approved by ${approver}: ${holdId} ran once (upstream ${String(status)}).\n`);
  } else if (denied) {
    io.stdout(`Denied by ${approver}: ${holdId} was refused; nothing ran.\n`);
  } else {
    io.stderr(
      `Not ${answer === "approve" ? "approved" : "denied"}: ${String(status)} ${JSON.stringify(summary.reason_codes)}\n`,
    );
  }
  io.exit(ran || denied ? 0 : 1);
}
