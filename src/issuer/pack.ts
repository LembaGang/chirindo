// `chirindo issuer-pack` (B-439, spec rev 1 §3 to §9 with the Lead's rulings
// of §11): one zip that answers a written request about one customer's
// purchases, built from a purchase-check directory opened read-only.
//
// Where the spec and the code differ, the code wins:
// - The purchase check retains each receipt's arguments but not the
//   instruction's text (only its digest), so the texts come from
//   --instructions-dir: every *.json there is read as an instruction, and its
//   JCS sha256 is the digest a decision cites.
// - Ruling 4 signs the manifest with the provider's key: --provider-key, which
//   must be the principal key of the instruction (limit 2: the provider signs
//   the instruction).
// - Ruling 3 makes the summary a PDF (summary.pdf); there is no summary.html.
// - No evidence-bundle verifier ships in this package (it is in
//   examples/evidence-bundle), so a stated charge is carried in charge/ and
//   pack.json says that no bundle verdict was computed.

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { GATE_VERSION } from "../version.js";
import {
  buildIdentityFile,
  buildJwk,
  buildJwks,
  contentOf,
  entryHashOfCanonical,
  formatVerifyResult,
  jcs,
  jcsBytes,
  publicKeyBase64Url,
  readChainFile,
  readIdentityFile,
  rfc7638Thumbprint,
  runVerify,
  strictJsonParse,
  type SignedRecord,
} from "../vendor/recorder/index.js";
import { collectReceiptsFromWitness, sidecarPathFor, verifyAgainstWitness, type WitnessPub } from "../witness.js";
import { isPlainObject, jcsSha256, m6Check, parseStrictJson, readInstruction } from "../purchase/m6.js";
import { compareInstants, TIME_RE } from "../purchase/time.js";
import { renderPdf, PDF_MAX_BYTES, type PdfLine } from "./pdf.js";
import {
  CONSENT_NOT_SUPPLIED,
  FIRST_SCREEN_LIMITS,
  ISSUER_PACK_VERSION,
  NOT_CONSENT,
  NOT_ENDORSED,
  NOT_THIS_FORMAT,
  RULE_QUOTE,
  mappingRows,
  packLimits,
  type MappingRow,
  type PackLimit,
} from "./texts.js";
import { aliasKey, quoteName, REFUSED_CHARS, unsafeNameReason, writeZip } from "./zip.js";

export type Selection =
  | { kind: "range"; from: string; to: string }
  | { kind: "order"; merchant: string; orderRef: string }
  | { kind: "instruction"; sha256: string };

export type WitnessMode =
  | { mode: "online"; baseUrl: string; pinned: WitnessPub; name: string }
  | { mode: "sidecar"; pinned: WitnessPub; name: string };

export interface IssuerPackOptions {
  dir: string;
  selection: Selection;
  instructionsDir: string;
  requestFile: string;
  consentFile: string;
  consentMissingOk?: boolean;
  chargeFile?: string;
  // The gate key: an identity.json (default <dir>/identity.json), or a JWKS URL.
  keyFile?: string;
  jwksUrl?: string;
  witness?: WitnessMode;
  providerKeyFile: string;
  now?: string;
  allowFailed?: boolean;
  sameParty?: boolean;
}

export type Refusal =
  | "invalid-input"
  | "chain-broken"
  | "decision-without-instruction"
  | "decision-without-args"
  | "no-records"
  | "consent-missing"
  | "shared-chain"
  | "several-instructions";

export const REFUSAL_EXIT: Record<Refusal, number> = {
  "invalid-input": 2,
  "chain-broken": 3,
  "decision-without-instruction": 4,
  "decision-without-args": 4,
  "no-records": 5,
  "consent-missing": 6,
  // Ruling 1 (one customer per pack); spec §3 gives these no code, so 7.
  "shared-chain": 7,
  "several-instructions": 7,
};

export type IssuerPackResult =
  | { ok: true; zip: Buffer; manifestSha256: string; members: { path: string; sha256: string; bytes: number }[]; failure: string | null; pdfBytes: number }
  | { ok: false; refusal: Refusal; exit: number; message: string };

class Refused extends Error {
  constructor(readonly refusal: Refusal, message: string) {
    super(message);
  }
}
const refuse = (r: Refusal, m: string): never => {
  throw new Refused(r, m);
};

type Obj = Record<string, unknown>;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const SESSION_FILE_RE = /^([0-9a-f]{32})\.jsonl$/;
const hexOf = (h: string) => h.slice("sha256:".length);
const sha256Hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const asJson = (v: unknown) => Buffer.from(JSON.stringify(v, null, 2) + "\n", "utf8");
// Decision rows printed in the PDF; the rest are in pack.json, and the PDF says so.
export const PDF_MAX_DECISION_ROWS = 5000;

function readJsonFile(path: string, what: string): { bytes: Buffer; value: unknown } {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (e) {
    return refuse("invalid-input", `cannot read ${what} ${path} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})`);
  }
  const p = parseStrictJson(bytes.toString("utf8"));
  if (!p.ok) return refuse("invalid-input", `${what} ${path} is not strict JSON (${p.problem})`);
  return { bytes, value: p.value };
}

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;

interface Consent {
  reference: string;
  app_login_id?: string;
}

interface ChainInfo {
  sessionId: string;
  path: string;
  bytes: Buffer;
  records: SignedRecord[];
}

interface Decision {
  at: string;
  session_id: string;
  seq: number;
  entry_hash: string;
  decision: "allow" | "deny";
  reasons: string[];
  instruction_sha256: string;
  merchant_id: string;
  merchant_order_id: string | null;
  checkout_ref: string | null;
  order_sha256: string;
  args_hash: string;
  witness: string;
}

const checkOf = (r: SignedRecord) => (r as unknown as { check?: Obj }).check;

function selected(r: SignedRecord, s: Selection): boolean {
  const c = checkOf(r);
  if (!isPlainObject(c)) return false;
  if (s.kind === "instruction") return c["instruction_sha256"] === s.sha256;
  if (s.kind === "order") return c["merchant_id"] === s.merchant && (c["merchant_order_id"] === s.orderRef || c["checkout_ref"] === s.orderRef);
  const at = c["at"];
  return typeof at === "string" && TIME_RE.test(at) && compareInstants(at, s.from) >= 0 && compareInstants(at, s.to) < 0;
}

// Builds the pack in memory. Never writes under opts.dir; works on copies in
// a temporary directory, removed before it returns.
export async function buildIssuerPack(opts: IssuerPackOptions): Promise<IssuerPackResult> {
  const work = mkdtempSync(join(tmpdir(), "chirindo-issuer-pack-"));
  try {
    return await build(opts, work);
  } catch (e) {
    if (e instanceof Refused) return { ok: false, refusal: e.refusal, exit: REFUSAL_EXIT[e.refusal], message: e.message };
    throw e;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

async function build(opts: IssuerPackOptions, work: string): Promise<IssuerPackResult> {
  // ---- inputs (invalid-input) ---------------------------------------------
  const createdAt = opts.now ?? new Date().toISOString();
  if (!TIME_RE.test(createdAt) || !Number.isFinite(Date.parse(createdAt))) refuse("invalid-input", `--now must be a Z instant (got ${createdAt})`);
  const sel = opts.selection;
  if (sel.kind === "range") {
    for (const t of [sel.from, sel.to]) if (!TIME_RE.test(t) || !Number.isFinite(Date.parse(t))) refuse("invalid-input", `--from and --to must be Z instants (got ${t})`);
    if (compareInstants(sel.from, sel.to) >= 0) refuse("invalid-input", "--from must be before --to (the range is start inclusive, end exclusive)");
  } else if (sel.kind === "instruction") {
    if (!SHA256_RE.test(sel.sha256)) refuse("invalid-input", "--instruction must be sha256: followed by 64 lowercase hex characters");
  } else if (!isStr(sel.merchant) || !isStr(sel.orderRef)) refuse("invalid-input", "--order-ref must be <merchant>:<order_ref>, both non-empty");

  const request = readJsonFile(opts.requestFile, "--request-file");
  const rq = request.value;
  if (!isPlainObject(rq) || !isStr(rq["requester"]) || !isStr(rq["reference"]) || !isStr(rq["received"])) {
    refuse("invalid-input", '--request-file must be a JSON object with non-empty strings "requester", "reference" and "received"');
  }
  const consentDoc = readJsonFile(opts.consentFile, "--consent-file").value;
  if (!isPlainObject(consentDoc)) refuse("invalid-input", "--consent-file must be a JSON object of instruction sha256 to consent entry");
  const consents = new Map<string, Consent>();
  for (const [k, v] of Object.entries(consentDoc as Obj)) {
    if (!SHA256_RE.test(k)) refuse("invalid-input", `--consent-file: key ${JSON.stringify(k)} is not sha256:<64 hex>`);
    if (!isPlainObject(v) || !isStr(v["reference"]) || Object.keys(v).some((m) => m !== "reference" && m !== "app_login_id") || (v["app_login_id"] !== undefined && !isStr(v["app_login_id"]))) {
      refuse("invalid-input", `--consent-file: ${k} must be {"reference": string, "app_login_id"?: string}`);
    }
    consents.set(k, v as unknown as Consent);
  }
  const charge = opts.chargeFile !== undefined ? readJsonFile(opts.chargeFile, "--charge-file") : null;

  let providerKey: KeyObject;
  try {
    providerKey = createPrivateKey(readFileSync(opts.providerKeyFile));
  } catch (e) {
    return refuse("invalid-input", `cannot read --provider-key ${opts.providerKeyFile} as a private key (${(e as Error).message.split("\n")[0]})`);
  }
  if (providerKey.asymmetricKeyType !== "ed25519") refuse("invalid-input", "--provider-key must be an Ed25519 private key");
  const providerPub = createPublicKey(providerKey);
  const providerX = (providerPub.export({ format: "jwk" }) as { x: string }).x;

  const instructions = new Map<string, { file: string; bytes: Buffer; value: Obj }>();
  let names: string[];
  try {
    names = readdirSync(opts.instructionsDir).filter((n) => n.endsWith(".json")).sort();
  } catch (e) {
    return refuse("invalid-input", `cannot read --instructions-dir ${opts.instructionsDir} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})`);
  }
  for (const n of names) {
    const bytes = readFileSync(join(opts.instructionsDir, n));
    const r = readInstruction(bytes.toString("utf8"));
    if (!r.ok || !isPlainObject(r.value)) refuse("invalid-input", `--instructions-dir: ${n} is not an instruction (${r.ok ? "not an object" : r.problem})`);
    instructions.set(jcsSha256((r as { value: unknown }).value), { file: n, bytes, value: (r as { value: Obj }).value });
  }

  const identityPath = opts.keyFile ?? join(opts.dir, "identity.json");
  let gateIdentity;
  try {
    gateIdentity = readIdentityFile(identityPath);
  } catch (e) {
    return refuse("invalid-input", `cannot read the gate identity ${identityPath} (${(e as Error).message})`);
  }
  const gatePub = createPublicKey(gateIdentity.public_key_pem);

  // ---- the chains, read once ------------------------------------------------
  const chainsDir = join(opts.dir, "purchase-chains");
  let files: string[];
  try {
    files = readdirSync(chainsDir).filter((n) => SESSION_FILE_RE.test(n)).sort();
  } catch (e) {
    return refuse("invalid-input", `cannot read ${chainsDir} (${(e as NodeJS.ErrnoException).code ?? "unreadable"}); --dir must be a purchase-check directory`);
  }
  const chains: ChainInfo[] = [];
  for (const n of files) {
    const path = join(chainsDir, n);
    const bytes = readFileSync(path);
    if (bytes.length === 0) continue;
    const copy = join(work, n);
    writeFileSync(copy, bytes);
    let records: SignedRecord[];
    try {
      records = readChainFile(copy).records;
    } catch (e) {
      // Unreadable: it may hold selected decisions, so it is not passed over.
      return refuse("chain-broken", `chain ${path} does not read (${(e as Error).message}); a chain that cannot be read may hold selected decisions`);
    }
    chains.push({ sessionId: SESSION_FILE_RE.exec(n)![1]!, path, bytes, records });
  }

  const picked: { chain: ChainInfo; record: SignedRecord }[] = [];
  for (const c of chains) for (const r of c.records) if (selected(r, sel)) picked.push({ chain: c, record: r });
  if (picked.length === 0) refuse("no-records", `the selection matches no decision in ${chainsDir}`);

  // Ruling 1: one customer per pack, so one instruction and only its chains.
  const cited = [...new Set(picked.map((p) => checkOf(p.record)!["instruction_sha256"] as string))].sort();
  if (cited.length > 1) {
    refuse("several-instructions", `the selection spans ${cited.length} instructions (${cited.join(", ")}); one customer per pack (Lead ruling 1): select one instruction`);
  }
  const digest = cited[0]!;
  const carried = [...new Map(picked.map((p) => [p.chain.sessionId, p.chain])).values()];
  for (const c of carried) {
    const other = c.records.map((r) => checkOf(r)?.["instruction_sha256"]).find((d) => d !== digest);
    if (other !== undefined || c.records.some((r) => !isPlainObject(checkOf(r)))) {
      refuse("shared-chain", `chain ${c.path} also holds decisions under another instruction (${String(other)}); one customer per pack (Lead ruling 1): v1 needs one purchase-check chain per customer instruction, and carries it whole`);
    }
  }

  // ---- verification ------------------------------------------------------------
  const failures: string[] = [];
  const verified = new Map<string, { mode: string; command: string[]; offline: string[]; exit: number; output: string; through: number | null; receivedAt: string | null; receipts: unknown[] | null }>();
  for (const c of carried) {
    const copy = join(work, `${c.sessionId}.jsonl`);
    const sidecar = sidecarPathFor(c.path);
    const hasSidecar = existsSync(sidecar);
    if (hasSidecar) copyFileSync(sidecar, sidecarPathFor(copy));
    const result = opts.jwksUrl !== undefined ? await runVerify({ chainPath: copy, jwksUrl: opts.jwksUrl }) : runVerify({ chainPath: copy, identityPath });
    const f = formatVerifyResult(result);
    const keyArgs = opts.jwksUrl !== undefined ? ["--jwks", opts.jwksUrl] : ["--key", identityPath];
    const command = ["chirindo", "verify", c.path, ...keyArgs];
    const offline = ["chirindo", "verify", `chains/${c.sessionId}.jsonl`, "--key", "keys/gate-identity.json"];
    let output = f.line;
    let exit: number = f.exitCode;
    let through: number | null = null;
    let receivedAt: string | null = null;
    let receipts: unknown[] | null = null;
    let mode = "chain only, no witness";
    if (result.kind !== "valid") {
      failures.push(`chain ${c.sessionId} does not verify: ${f.line.split("\n")[0]}`);
    } else if (opts.witness !== undefined) {
      const w = opts.witness;
      const wArgs = ["--witness-key", "witness/witness-key.jwk", "--witness-name", w.name];
      if (w.mode === "online") {
        mode = "online";
        command.push("--witness", w.baseUrl, "--witness-key", w.pinned.hex, "--witness-name", w.name);
        const got = await collectReceiptsFromWitness(w.baseUrl, c.records[0]!.kid, c.sessionId);
        receipts = got.ok ? got.receipts : null;
      } else {
        mode = "sidecar";
        command.push("--witness-file", sidecar, "--witness-key", w.pinned.hex, "--witness-name", w.name);
      }
      if (hasSidecar) offline.push("--witness-file", `witness/${c.sessionId}.witness.ndjson`, ...wArgs);
      if (w.mode === "sidecar" && !hasSidecar) {
        output = `UNVERIFIABLE — witness receipts unavailable: sidecar ${sidecar} not found`;
        exit = 1;
      } else {
        const wv = await verifyAgainstWitness({
          chainPath: copy,
          validText: f.line,
          validExit: f.exitCode,
          witnessName: w.name,
          pinned: w.pinned,
          ...(w.mode === "online" ? { baseUrl: w.baseUrl } : { sidecarPath: sidecarPathFor(copy) }),
        });
        output = wv.text;
        exit = wv.code;
        if (output.startsWith("TAMPERED")) failures.push(`chain ${c.sessionId} against the witness: ${output.split("\n")[0]}`);
        const m = /^WITNESSED through count (\d+), received_at (\S+),/m.exec(output);
        if (m !== null) {
          through = Number(m[1]);
          receivedAt = m[2]!;
        }
      }
    }
    verified.set(c.sessionId, { mode, command, offline, exit, output, through, receivedAt, receipts });
  }
  if (failures.length > 0 && opts.allowFailed !== true) refuse("chain-broken", failures.join("; ") + " (--allow-failed builds the pack with the failure as its first line)");
  const failure = failures.length > 0 ? `FAILED: ${failures.join("; ")}` : null;

  // ---- the instruction, the arguments, the consent ------------------------------
  const ins = instructions.get(digest);
  if (ins === undefined) {
    refuse("decision-without-instruction", `the selected decisions cite instruction ${digest}, whose text is not in --instructions-dir ${opts.instructionsDir}`);
  }
  const principal = ins!.value["principal"];
  const principalX = isPlainObject(principal) && isPlainObject(principal["public_key_jwk"]) ? principal["public_key_jwk"]["x"] : undefined;
  if (principalX !== providerX) {
    refuse("invalid-input", `--provider-key is not the principal key of instruction ${digest}; the manifest is signed by the provider that signed the instruction (Lead ruling 4)`);
  }

  const args = new Map<string, Buffer>();
  const decisions: Decision[] = [];
  for (const { chain, record } of picked) {
    const c = checkOf(record)!;
    const ev = record.event as unknown as Obj;
    const ah = ev["args_hash"];
    const entryHash = entryHashOfCanonical(jcsBytes(contentOf(record)));
    if (typeof ah !== "string" || !SHA256_RE.test(ah)) refuse("decision-without-args", `chain ${chain.sessionId} record ${record.seq} has no args_hash`);
    const argsPath = join(opts.dir, "purchase-args", chain.sessionId, `${record.seq}-${hexOf(ah as string).slice(0, 32)}.json`);
    let bytes: Buffer;
    try {
      bytes = readFileSync(argsPath);
    } catch {
      return refuse("decision-without-args", `the retained arguments of chain ${chain.sessionId} record ${record.seq} are missing (${argsPath})`);
    }
    if (`sha256:${sha256Hex(bytes)}` !== ah) refuse("decision-without-args", `the retained arguments ${argsPath} do not hash to the receipt's args_hash ${ah}`);
    args.set(hexOf(entryHash), bytes);
    const v = verified.get(chain.sessionId)!;
    const witness =
      opts.witness === undefined
        ? "not checked (no witness given)"
        : v.through !== null && record.seq < v.through
          ? `witnessed: checkpoint count ${v.through}, received_at ${v.receivedAt}`
          : v.through !== null
            ? "after the last witnessed checkpoint: not witness-protected"
            : `not shown: ${v.output.split("\n")[0]}`;
    decisions.push({
      at: c["at"] as string,
      session_id: chain.sessionId,
      seq: record.seq,
      entry_hash: entryHash,
      decision: ev["decision"] === "allow" ? "allow" : "deny",
      reasons: c["reasons"] as string[],
      instruction_sha256: digest,
      merchant_id: c["merchant_id"] as string,
      merchant_order_id: (c["merchant_order_id"] as string | null) ?? null,
      checkout_ref: (c["checkout_ref"] as string | null) ?? null,
      order_sha256: c["order_sha256"] as string,
      args_hash: ah as string,
      witness,
    });
  }
  decisions.sort((a, b) => compareInstants(a.at, b.at) || (a.session_id < b.session_id ? -1 : a.session_id > b.session_id ? 1 : a.seq - b.seq));

  const consent = consents.get(digest) ?? null;
  if (consent === null && opts.consentMissingOk !== true) refuse("consent-missing", `instruction ${digest} has no entry in --consent-file (--consent-missing-ok builds the pack and prints CONSENT NOT SUPPLIED first)`);

  // ---- the members ---------------------------------------------------------------
  const constraints = isPlainObject(ins!.value["constraints"]) ? ins!.value["constraints"] : {};
  const mapping = mappingRows(consent?.app_login_id !== undefined);
  const limits = packLimits(opts.sameParty === true);
  const witnessName = opts.witness?.name ?? null;
  const bundleNote =
    charge === null
      ? "No stated charge was supplied (--charge-file), so no evidence-bundle verdict."
      : "No evidence-bundle verdict was computed: this package carries no evidence-bundle verifier (it is examples/evidence-bundle in the source repository). The stated charge is carried in charge/charge.json as supplied.";

  const members = new Map<string, Buffer>();
  members.set(`instructions/${hexOf(digest)}.json`, ins!.bytes);
  if (consent !== null) members.set(`consent/${hexOf(digest)}.json`, asJson(consent));
  for (const c of carried) {
    members.set(`chains/${c.sessionId}.jsonl`, c.bytes);
    const sc = sidecarPathFor(c.path);
    if (existsSync(sc)) members.set(`witness/${c.sessionId}.witness.ndjson`, readFileSync(sc));
    const v = verified.get(c.sessionId)!;
    if (v.receipts !== null) members.set(`witness/${c.sessionId}.receipts.json`, asJson(v.receipts));
    members.set(`verify/${c.sessionId}.txt`, Buffer.from(`$ ${v.command.join(" ")}\n# ${v.mode}, exit ${v.exit}\n${v.output}\n`, "utf8"));
    members.set(`verify/${c.sessionId}.json`, asJson({ label: v.mode, command: v.command, exit: v.exit, output: v.output, offline_command: v.offline }));
  }
  for (const [h, b] of args) members.set(`args/${h}.json`, b);
  if (opts.witness !== undefined) {
    // A JWK file, the form `chirindo verify --witness-key` reads from a path.
    members.set("witness/witness-key.jwk", asJson({ kty: "OKP", crv: "Ed25519", x: Buffer.from(opts.witness.pinned.hex, "hex").toString("base64url"), kid: opts.witness.pinned.id }));
    members.set("witness/witness-key.json", asJson({ public_key_hex: opts.witness.pinned.hex, public_key_id: opts.witness.pinned.id, witness_name: opts.witness.name }));
  }
  members.set("keys/gate-identity.json", asJson(buildIdentityFile(gatePub)));
  members.set("keys/gate-jwks.json", asJson(buildJwks([buildJwk({ kid: gateIdentity.kid, publicKeyBase64Url: gateIdentity.public_key_b64url })])));
  const providerKid = rfc7638Thumbprint(providerPub);
  members.set("keys/provider-jwk.json", asJson({ kty: "OKP", crv: "Ed25519", x: providerX, kid: providerKid }));
  members.set("request/request.json", request.bytes);
  if (charge !== null) members.set("charge/charge.json", charge.bytes);
  members.set("LIMITS.txt", Buffer.from(limitsText(limits), "utf8"));

  const packJson = {
    v: ISSUER_PACK_VERSION,
    failure,
    consent_supplied: consent !== null,
    notices: { not_endorsed: NOT_ENDORSED, not_this_format: NOT_THIS_FORMAT, not_consent: NOT_CONSENT, rule: RULE_QUOTE },
    request: { ...(rq as Obj), statement_of: "the provider" },
    selection: sel,
    instruction: {
      sha256: digest,
      valid_from: constraints["valid_from"] ?? null,
      valid_until: constraints["valid_until"] ?? null,
      text: typeof ins!.value["text"] === "string" ? ins!.value["text"] : null,
      member: `instructions/${hexOf(digest)}.json`,
    },
    consent: consent === null ? null : { ...consent, statement_of: "the provider" },
    decisions,
    chains: carried.map((c) => {
      const v = verified.get(c.sessionId)!;
      return { session_id: c.sessionId, records: c.records.length, verify: { label: v.mode, exit: v.exit, first_line: v.output.split("\n")[0] ?? "" } };
    }),
    witness_name: witnessName,
    charge_supplied: charge !== null,
    bundle_verdict: null,
    bundle_verdict_note: bundleNote,
    mapping,
    limits,
  };
  members.set("pack.json", asJson(packJson));

  let pdf = renderPdf(summaryLines(packJson, decisions, mapping, limits, consent, failure, false));
  if (pdf.replaced > 0) pdf = renderPdf(summaryLines(packJson, decisions, mapping, limits, consent, failure, true));
  if (pdf.bytes.length >= PDF_MAX_BYTES) refuse("invalid-input", `summary.pdf would be ${pdf.bytes.length} bytes, not under ${PDF_MAX_BYTES}`);
  members.set("summary.pdf", pdf.bytes);

  // ---- manifest, signature, zip ----------------------------------------------------
  const listed = [...members.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, b]) => ({ path, sha256: `sha256:${sha256Hex(b)}`, bytes: b.length }));
  const manifest = {
    v: ISSUER_PACK_VERSION,
    generator: { name: "@headlessoracle/chirindo", version: GATE_VERSION, commit: null, commit_note: "the npm package carries no commit id; its version names the release" },
    created_at: createdAt,
    created_at_clock: opts.now !== undefined ? "--now, as the person running the generator gave it" : "the generator's clock",
    selection: sel,
    instruction_sha256: digest,
    signed_by: { kid: providerKid, role: "provider (the instruction's principal key)" },
    members: listed,
  };
  const manifestBytes = Buffer.from(jcs(manifest), "utf8");
  const sig = edSign(null, manifestBytes, providerKey).toString("base64url");
  const sigBytes = asJson({ alg: "Ed25519", kid: providerKid, key: "keys/provider-jwk.json", signs: "the bytes of MANIFEST.json (its JCS form)", sig });
  const zip = writeZip(
    [{ path: "MANIFEST.json", data: manifestBytes }, { path: "MANIFEST.sig", data: sigBytes }, ...listed.map((m) => ({ path: m.path, data: members.get(m.path)! }))],
    new Date(createdAt),
  );
  return { ok: true, zip, manifestSha256: `sha256:${sha256Hex(manifestBytes)}`, members: listed, failure, pdfBytes: pdf.bytes.length };
}

function limitsText(limits: PackLimit[]): string {
  return limits.map((l) => `${l.id}: ${l.text}`).join("\n\n") + "\n";
}

function summaryLines(
  p: { request: Obj; selection: Selection; instruction: Obj; witness_name: string | null; bundle_verdict_note: string; chains: { session_id: string; records: number; verify: { label: string; exit: number; first_line: string } }[] },
  decisions: Decision[],
  mapping: MappingRow[],
  limits: PackLimit[],
  consent: Consent | null,
  failure: string | null,
  replacedNote: boolean,
): PdfLine[] {
  const L: PdfLine[] = [];
  const h = (t: string) => L.push({ text: "" }, { text: t, bold: true });
  const t = (text: string, indent = 0) => L.push({ text, indent });
  if (failure !== null) L.push({ text: failure, bold: true });
  if (consent === null) L.push({ text: CONSENT_NOT_SUPPLIED, bold: true });
  L.push({ text: "Issuer pack: the provider's answer to a written request", bold: true });
  t(NOT_ENDORSED);
  t(NOT_THIS_FORMAT);
  t(`${RULE_QUOTE.source}, ${RULE_QUOTE.provision}: "${RULE_QUOTE.text}"`);
  t(NOT_CONSENT);
  if (replacedNote) t("Characters the PDF font cannot show are printed as ?; pack.json carries the exact text.");
  h("Read first");
  for (const id of FIRST_SCREEN_LIMITS) {
    const l = limits.find((x) => x.id === id)!;
    t(`${l.id}: ${l.text}`);
  }
  h("The request (the provider's statement)");
  t(`requester: ${String(p.request["requester"])}`);
  t(`reference: ${String(p.request["reference"])}`);
  t(`received: ${String(p.request["received"])}`);
  h("Selection");
  const s = p.selection;
  t(s.kind === "range" ? `gate-clock range from ${s.from} (inclusive) to ${s.to} (exclusive)` : s.kind === "order" ? `merchant ${s.merchant}, order reference ${s.orderRef}` : `every decision under instruction ${s.sha256}`);
  h("The instruction");
  t(`sha256: ${String(p.instruction["sha256"])}`);
  t(`valid_from: ${String(p.instruction["valid_from"])}; valid_until: ${String(p.instruction["valid_until"])}`);
  t(`text: ${String(p.instruction["text"])}`);
  t(consent === null ? "consent reference: NOT SUPPLIED" : `consent reference (the provider's statement): ${consent.reference}`);
  if (consent?.app_login_id !== undefined) t(`APP login ID (the provider's statement): ${consent.app_login_id}`);
  h("Verification of each chain");
  for (const c of p.chains) t(`chain ${c.session_id}, ${c.records} records: ${c.verify.label}, exit ${c.verify.exit}: ${c.verify.first_line}`);
  t(`Settlement verdict: ${p.bundle_verdict_note}`);
  h(`Decisions (${decisions.length})`);
  for (const d of decisions.slice(0, PDF_MAX_DECISION_ROWS)) {
    t(`${d.at}  ${d.decision.toUpperCase()}  ${d.reasons.length === 0 ? "no reasons" : d.reasons.join(" ")}`);
    t(`merchant ${d.merchant_id}, order ${d.merchant_order_id ?? "-"}, checkout ${d.checkout_ref ?? "-"}; chain ${d.session_id} seq ${d.seq}; witness: ${d.witness}`, 2);
  }
  if (decisions.length > PDF_MAX_DECISION_ROWS) t(`The other ${decisions.length - PDF_MAX_DECISION_ROWS} decisions are listed in pack.json.`);
  h("What the pack carries for each category");
  for (const m of mapping) {
    t(`${m.state}: ${m.category} (${m.source})`);
    t(`carries: ${m.carries}. ${m.limit}`, 2);
  }
  h("Limits");
  for (const l of limits) t(`${l.id}: ${l.text}`);
  return L;
}

// ---- checking a pack from its members alone ------------------------------------------

export type PackCheckState = "PASS" | "FAIL" | "NOT-VERIFIED";
export type PackCheckId =
  | "zip"
  | "member-names"
  | "manifest"
  | "members"
  | "manifest-sig"
  | "provider-kid"
  | "gate-key"
  | "gate-pin"
  | "instruction"
  | "witness-key"
  | "chain";
export interface PackCheckEntry {
  id: PackCheckId;
  state: PackCheckState;
  message: string;
}
export type PackVerdict = "OK" | "FAIL" | "NOT-VERIFIED";

export interface PackCheck {
  // True only for verdict OK.
  ok: boolean;
  // The text output: one line per check (OK, FAIL or NOT-VERIFIED), any NOTE
  // line, and last a VERDICT line.
  lines: string[];
  verdict: PackVerdict;
  checks: PackCheckEntry[];
  // RFC 7638 thumbprints computed from the keys in the pack; null when the key
  // could not be read.
  provider_thumbprint: string | null;
  gate_thumbprint: string | null;
  gate_pinned: boolean;
}

export interface PackCheckOptions {
  // Thumbprints the gate key must be among (`--expect-thumbprint`). Empty or
  // absent: the chains are verified under the gate key carried in the pack.
  expectThumbprints?: string[];
}

const LINE_PREFIX: Record<PackCheckState, string> = { PASS: "OK", FAIL: "FAIL", "NOT-VERIFIED": "NOT-VERIFIED" };
export const GATE_NOT_PINNED_NOTE = "NOTE gate key not pinned: chains were verified under the keys/gate-identity.json carried in the pack";

// Internal (not a package export): the second name guard. True when the
// member name resolves inside `dir`. readZip has already refused absolute,
// drive-letter, .. and backslash names; this holds even if it had not.
export function memberPathInside(dir: string, name: string): boolean {
  return resolve(dir, ...name.split("/")).startsWith(resolve(dir) + sep);
}

// The thumbprint of an Ed25519 key given by its base64url x, via the vendored
// rfc7638Thumbprint. Throws when x is not a key.
function thumbprintOfX(x: unknown): string {
  return rfc7638Thumbprint(createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: String(x) }, format: "jwk" }));
}

const REFUSED_ALL = new RegExp(REFUSED_CHARS.source, "g");
const CHAIN_MEMBER_RE = /^chains\/[0-9a-f]{32}\.jsonl$/;
// The folders the checker reads by their exact lower-case names.
const CHECKED_FOLDERS = ["chains/", "witness/", "instructions/", "keys/"];
const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

// Why a parsed MANIFEST.json cannot be read as a list of members, or null:
// a plain object whose members is a list of plain objects, each with a path
// readZip would accept, a string sha256 and a non-negative integer bytes.
function manifestProblem(manifest: unknown): string | null {
  if (!isPlainObject(manifest)) return "MANIFEST.json is not a JSON object";
  const list = manifest["members"];
  if (!Array.isArray(list)) return "MANIFEST.json members is not a list";
  const seen = new Map<string, number>();
  for (let i = 0; i < list.length; i++) {
    const e: unknown = list[i];
    const at = `MANIFEST.json members[${i}]`;
    if (!isPlainObject(e)) return `${at} is not an object`;
    const path = e["path"];
    if (typeof path !== "string") return `${at}.path is not a string`;
    const why = unsafeNameReason(path);
    if (why !== null) return `${at}.path ${quoteName(path)} ${why}`;
    const j = seen.get(path);
    if (j !== undefined) return `${at}.path ${quoteName(path)} is already listed at members[${j}]`;
    seen.set(path, i);
    if (typeof e["sha256"] !== "string") return `${at}.sha256 is not a string`;
    const bytes = e["bytes"];
    if (typeof bytes !== "number" || !Number.isSafeInteger(bytes) || bytes < 0) return `${at}.bytes is not a non-negative integer`;
  }
  return null;
}

// Offline: the zip's member names, the members against the manifest, the
// manifest's signature and the stated key ids against the thumbprint computed
// from keys/provider-jwk.json, the gate key, the instruction under its
// principal, then `chirindo verify` on each chain with keys/gate-identity.json
// and, when the pack carries them, the witness sidecar and key. Reads nothing
// outside the zip. Each check is PASS, FAIL or NOT-VERIFIED; the verdict is
// FAIL if any check fails, otherwise NOT-VERIFIED if any is, otherwise OK.
export async function checkIssuerPack(zipBytes: Buffer, options: PackCheckOptions = {}): Promise<PackCheck> {
  const { readZip, UnsafeMemberNameError } = await import("./zip.js");
  const pins = options.expectThumbprints ?? [];
  const checks: PackCheckEntry[] = [];
  const lines: string[] = [];
  let providerTp: string | null = null;
  let gateTp: string | null = null;
  // The last line of defence (B-1): whatever the source of a message (a
  // JSON.parse error, a verifier line, a thrown error), no refused character
  // reaches `lines` or `checks` raw; each is written as its \uXXXX escape.
  const add = (id: PackCheckId, state: PackCheckState, message: string) => {
    const safe = message.replace(REFUSED_ALL, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    checks.push({ id, state, message: safe });
    lines.push(`${LINE_PREFIX[state]} ${safe}`);
  };
  const bad = (id: PackCheckId, message: string) => add(id, "FAIL", message);
  const failed = () => checks.some((c) => c.state === "FAIL");
  const done = (): PackCheck => {
    const verdict: PackVerdict = failed() ? "FAIL" : checks.some((c) => c.state === "NOT-VERIFIED") ? "NOT-VERIFIED" : "OK";
    return {
      ok: verdict === "OK",
      lines: [...lines, `VERDICT ${verdict}`],
      verdict,
      checks,
      provider_thumbprint: providerTp,
      gate_thumbprint: gateTp,
      gate_pinned: pins.length > 0,
    };
  };

  let z: Map<string, Buffer>;
  try {
    z = readZip(zipBytes);
  } catch (e) {
    if (e instanceof UnsafeMemberNameError) bad("member-names", `unsafe member name ${quoteName(e.member)}: ${e.reason}; nothing was written to disk`);
    else bad("zip", errorText(e));
    return done();
  }
  // A crafted pack gives a FAIL result with its VERDICT line, never a crash.
  const body = async (): Promise<PackCheck> => {
    // Every name is checked against the folder it would be written to before
    // that folder exists, so a refused pack writes nothing at all.
    const dir = join(tmpdir(), `chirindo-issuer-check-${randomBytes(8).toString("hex")}`);
    for (const p of z.keys()) {
      if (!memberPathInside(dir, p)) {
        bad("member-names", `unsafe member name ${quoteName(p)}: does not resolve to a path inside the checker's temp folder; nothing was written to disk`);
        return done();
      }
    }
    // A member whose top folder differs from one the checker reads only by
    // case or Unicode normalization is read under none of them, and a file
    // system that folds case would put it in that folder, so it fails.
    for (const p of [...z.keys()].sort()) {
      const folder = CHECKED_FOLDERS.find((f) => aliasKey(p).startsWith(f));
      if (folder !== undefined && !p.startsWith(folder)) bad("member-names", `${quoteName(p)}: a member under a folder that differs from ${folder} only by case or Unicode normalization`);
    }

    const mBytes = z.get("MANIFEST.json");
    const sBytes = z.get("MANIFEST.sig");
    if (mBytes === undefined || sBytes === undefined) {
      bad("manifest", "MANIFEST.json or MANIFEST.sig is missing");
      return done();
    }
    let manifest: Obj;
    try {
      manifest = JSON.parse(mBytes.toString("utf8")) as Obj;
      if (jcs(manifest) !== mBytes.toString("utf8")) {
        bad("manifest", "MANIFEST.json is not in its JCS form");
        return done();
      }
    } catch (e) {
      bad("manifest", `MANIFEST.json does not read (${(e as Error).message})`);
      return done();
    }
    const problem = manifestProblem(manifest);
    if (problem !== null) {
      bad("manifest", problem);
      return done();
    }
    const listed = manifest["members"] as { path: string; sha256: string; bytes: number }[];
    const names = new Set(listed.map((m) => m.path));
    for (const m of listed) {
      const b = z.get(m.path);
      if (b === undefined) bad("members", `${quoteName(m.path)}: listed in the manifest, not in the zip`);
      else if (`sha256:${sha256Hex(b)}` !== m.sha256 || b.length !== m.bytes) bad("members", `${quoteName(m.path)}: sha256 or bytes differ from the manifest`);
    }
    for (const p of z.keys()) if (p !== "MANIFEST.json" && p !== "MANIFEST.sig" && !names.has(p)) bad("members", `${quoteName(p)}: in the zip, not in the manifest`);
    if (!failed()) add("members", "PASS", `${listed.length} members match the manifest`);

    // The provider key: the manifest signature, then every stated kid against
    // the thumbprint computed here. The file's own kid is never printed as checked.
    try {
      const sig = JSON.parse(sBytes.toString("utf8")) as Obj;
      const jwk = JSON.parse(z.get("keys/provider-jwk.json")!.toString("utf8")) as Obj;
      const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk["x"] as string }, format: "jwk" });
      providerTp = rfc7638Thumbprint(pub);
      if (sig["alg"] !== "Ed25519") bad("manifest-sig", `MANIFEST.sig alg is ${JSON.stringify(sig["alg"] ?? null)}, not "Ed25519"`);
      else if (edVerify(null, mBytes, pub, Buffer.from(String(sig["sig"]), "base64url"))) {
        add("manifest-sig", "PASS", `MANIFEST.sig verifies against keys/provider-jwk.json (computed RFC 7638 thumbprint ${providerTp})`);
      } else bad("manifest-sig", "MANIFEST.sig does not verify against keys/provider-jwk.json");
      const signedBy = isPlainObject(manifest["signed_by"]) ? manifest["signed_by"]["kid"] : undefined;
      const before = checks.length;
      if (jwk["kid"] !== undefined && jwk["kid"] !== providerTp) {
        bad("provider-kid", `keys/provider-jwk.json states kid ${JSON.stringify(jwk["kid"])}; the computed thumbprint is ${providerTp}`);
      }
      if (signedBy !== providerTp) bad("provider-kid", `MANIFEST.json signed_by.kid is ${JSON.stringify(signedBy ?? null)}; the computed thumbprint is ${providerTp}`);
      if (sig["kid"] !== providerTp) bad("provider-kid", `MANIFEST.sig kid is ${JSON.stringify(sig["kid"] ?? null)}; the computed thumbprint is ${providerTp}`);
      if (checks.length === before) add("provider-kid", "PASS", `MANIFEST.json signed_by.kid and MANIFEST.sig kid equal the computed thumbprint ${providerTp}`);
    } catch (e) {
      bad("manifest-sig", `MANIFEST.sig or keys/provider-jwk.json does not read (${(e as Error).message})`);
    }

    // The gate key, read as runVerify reads it (public_key_pem).
    try {
      const gBytes = z.get("keys/gate-identity.json");
      if (gBytes === undefined) throw new Error("keys/gate-identity.json is missing");
      const g = JSON.parse(gBytes.toString("utf8")) as Obj;
      const gPub = createPublicKey({ key: String(g["public_key_pem"]), format: "pem" });
      gateTp = rfc7638Thumbprint(gPub);
      const before = checks.length;
      if (g["kid"] !== undefined && g["kid"] !== gateTp) bad("gate-key", `keys/gate-identity.json states kid ${JSON.stringify(g["kid"])}; the computed thumbprint is ${gateTp}`);
      if (g["public_key_b64url"] !== undefined && g["public_key_b64url"] !== publicKeyBase64Url(gPub)) {
        bad("gate-key", "keys/gate-identity.json public_key_b64url names another key than its public_key_pem");
      }
      if (checks.length === before) add("gate-key", "PASS", `keys/gate-identity.json: computed RFC 7638 thumbprint ${gateTp}`);
    } catch (e) {
      gateTp = null;
      bad("gate-key", `keys/gate-identity.json does not read (${(e as Error).message})`);
    }
    if (pins.length > 0) {
      if (gateTp !== null && pins.includes(gateTp)) add("gate-pin", "PASS", `gate key thumbprint ${gateTp} is among the pinned thumbprints`);
      else bad("gate-pin", `gate key thumbprint ${gateTp ?? "(not computed)"} is not among the pinned thumbprints (${pins.join(", ")})`);
    } else lines.push(GATE_NOT_PINNED_NOTE);

    // The instruction, verified under its own principal. Only an instruction
    // that verifies says who signed it, so only then is the principal compared
    // with the signing key.
    const instructionNames = [...z.keys()].filter((k) => k.startsWith("instructions/")).sort();
    if (instructionNames.length === 0) bad("instruction", "the pack carries no instruction (no member under instructions/)");
    for (const p of instructionNames) {
      const r = readInstruction(z.get(p)!.toString("utf8"));
      if (!r.ok) {
        add("instruction", "NOT-VERIFIED", `${quoteName(p)}: does not parse as an instruction (${r.problem})`);
        continue;
      }
      let m: { ok: true } | { ok: false; problem: string };
      try {
        m = m6Check(r.value);
      } catch {
        m = { ok: false, problem: "unexpected-error" };
      }
      if (!m.ok) {
        add("instruction", "NOT-VERIFIED", `${quoteName(p)}: does not verify under its principal (${m.problem}), so it does not say who signed it`);
        continue;
      }
      const principal = (r.value as Obj)["principal"] as Obj;
      const principalTp = thumbprintOfX((principal["public_key_jwk"] as Obj)["x"]);
      if (providerTp !== null && principalTp === providerTp) add("instruction", "PASS", `${quoteName(p)}: verifies under its principal, whose thumbprint ${principalTp} is the signing key's`);
      else bad("instruction", `${quoteName(p)}: its principal's thumbprint ${principalTp} is not the signing key's computed thumbprint ${providerTp ?? "(not computed)"}`);
    }

    // Which members are chains. A member under chains/ with another name, or
    // under witness/ for no chain the pack carries, fails; none is skipped.
    const chainNames: string[] = [];
    for (const p of [...z.keys()].filter((k) => k.startsWith("chains/")).sort()) {
      if (CHAIN_MEMBER_RE.test(p)) chainNames.push(p);
      else bad("chain", `${quoteName(p)}: a member under chains/ that is not named chains/<32 lower-case hex>.jsonl`);
    }
    if (chainNames.length === 0) bad("chain", "the pack carries no chain (no member named chains/<32 lower-case hex>.jsonl)");
    for (const p of [...z.keys()].filter((k) => k.startsWith("witness/")).sort()) {
      if (p === "witness/witness-key.json" || p === "witness/witness-key.jwk") continue;
      const session = p.endsWith(".witness.ndjson") ? p.slice("witness/".length, -".witness.ndjson".length) : p.endsWith(".receipts.json") ? p.slice("witness/".length, -".receipts.json".length) : null;
      if (session !== null && z.has(`chains/${session}.jsonl`)) continue;
      bad("chain", `${quoteName(p)}: a member under witness/ that belongs to no chain carried in the pack`);
    }

    // Each chain is verified from its member's own bytes, written under a name
    // this checker picks: no path written here is built from a member name.
    mkdirSync(dir, { mode: 0o700 });
    try {
      const identityPath = join(dir, "gate-identity.json");
      const gBytes = z.get("keys/gate-identity.json");
      if (gBytes !== undefined) writeFileSync(identityPath, gBytes);
      const keyJson = z.get("witness/witness-key.json");
      const keyJwk = z.get("witness/witness-key.jwk");
      const { parseWitnessKeyArg, witnessPubFromRaw } = await import("../witness.js");

      // The witness key, used only when both key files read and name one key:
      // public_key_hex is the JWK's x, public_key_id is the JWK's kid when the
      // JWK states one, and witness_name is a name. Either file disagreeing or
      // not reading fails the pack, and no witness evidence is checked under it.
      let wkey: { pinned: WitnessPub; name: string } | null = null;
      if (keyJson !== undefined && keyJwk !== undefined) {
        const before = checks.length;
        let jwk: { raw: Buffer; jwkKid?: string } | null = null;
        try {
          const keyPath = join(dir, "witness-key.jwk");
          writeFileSync(keyPath, keyJwk);
          jwk = parseWitnessKeyArg(keyPath);
        } catch (e) {
          bad("witness-key", `witness/witness-key.jwk does not read (${errorText(e)})`);
        }
        let k: Obj | null = null;
        try {
          const parsed = strictJsonParse(keyJson.toString("utf8"));
          if (!isPlainObject(parsed)) throw new Error("not a JSON object");
          k = parsed;
        } catch (e) {
          bad("witness-key", `witness/witness-key.json does not read (${errorText(e)})`);
        }
        if (jwk !== null && k !== null) {
          const jwkHex = jwk.raw.toString("hex");
          const hex = k["public_key_hex"];
          const id = k["public_key_id"];
          const name = k["witness_name"];
          if (hex !== jwkHex) {
            const shown = typeof hex === "string" && /^[0-9a-f]{64}$/.test(hex) ? hex : JSON.stringify(hex ?? null);
            bad("witness-key", `witness/witness-key.json public_key_hex ${shown} is not the key in witness/witness-key.jwk (${jwkHex})`);
          }
          if (typeof id !== "string" || id.length === 0) bad("witness-key", `witness/witness-key.json public_key_id is ${JSON.stringify(id ?? null)}, not a key id`);
          else if (jwk.jwkKid !== undefined && id !== jwk.jwkKid) bad("witness-key", `witness/witness-key.json public_key_id ${JSON.stringify(id)} is not the kid in witness/witness-key.jwk (${JSON.stringify(jwk.jwkKid)})`);
          if (typeof name !== "string" || name.length === 0) bad("witness-key", `witness/witness-key.json witness_name is ${JSON.stringify(name ?? null)}, not a witness name`);
          if (checks.length === before) {
            wkey = { pinned: { pubObj: witnessPubFromRaw(jwk.raw), hex: jwkHex, id: id as string }, name: name as string };
            add("witness-key", "PASS", `witness/witness-key.json and witness/witness-key.jwk name one key: ${jwkHex}, key id ${JSON.stringify(id)}, witness ${JSON.stringify(name)}`);
          }
        }
      }

      for (const [i, p] of chainNames.entries()) {
        try {
          const session = p.slice("chains/".length, -".jsonl".length);
          const chainPath = join(dir, `chain-${i}.jsonl`);
          writeFileSync(chainPath, z.get(p)!);
          const r = runVerify({ chainPath, identityPath, ...(pins.length > 0 ? { expectThumbprints: pins } : {}) });
          const f = formatVerifyResult(r);
          if (r.kind !== "valid" || f.exitCode !== 0) {
            bad("chain", `${quoteName(p)}: ${f.line.split("\n")[0]}`);
            continue;
          }
          // The chain's witness evidence: the sidecar the gate wrote, and the
          // receipts the pack's builder collected from the witness. Each one the
          // pack carries is checked; none is skipped, and one that passes does
          // not cover for another that does not.
          const sidecar = `witness/${session}.witness.ndjson`;
          const receiptsName = `witness/${session}.receipts.json`;
          const sidecarBytes = z.get(sidecar);
          const receiptsBytes = z.get(receiptsName);
          if (sidecarBytes === undefined && receiptsBytes === undefined) {
            add("chain", "PASS", `${quoteName(p)}: ${f.line.split("\n")[0]} (no witness sidecar in the pack)`);
            continue;
          }
          if (wkey === null) {
            // Evidence the pack carries but cannot check is never called
            // absent: the chain is NOT-VERIFIED, so the verdict is too unless
            // a check fails (done(), above).
            const what = [sidecarBytes !== undefined ? `witness sidecar ${quoteName(sidecar)}` : null, receiptsBytes !== undefined ? `witness receipts ${quoteName(receiptsName)}` : null].filter((m) => m !== null);
            const [is, was] = what.length > 1 ? ["are", "were"] : ["is", "was"];
            const missing = [keyJson === undefined ? "witness/witness-key.json" : null, keyJwk === undefined ? "witness/witness-key.jwk" : null].filter((m) => m !== null);
            const why = missing.length > 0 ? `the witness key is not in the pack (missing ${missing.join(" and ")})` : "the witness key files in the pack do not read or do not agree (see the witness-key check)";
            add("chain", "NOT-VERIFIED", `${quoteName(p)}: ${f.line.split("\n")[0]}; ${what.join(" and ")} ${is} in the pack but ${was} not checked, because ${why}`);
            continue;
          }
          const common = { chainPath, validText: f.line, validExit: f.exitCode, witnessName: wkey.name, pinned: wkey.pinned };
          if (sidecarBytes !== undefined) {
            const sidecarPath = join(dir, `sidecar-${i}.ndjson`);
            writeFileSync(sidecarPath, sidecarBytes);
            const wv = await verifyAgainstWitness({ ...common, sidecarPath });
            if (wv.code !== 0) bad("chain", `${quoteName(p)} with ${quoteName(sidecar)}: ${wv.text.split("\n")[0]}`);
            else add("chain", "PASS", `${quoteName(p)}: ${wv.text.split("\n").join(" | ")}`);
          }
          if (receiptsBytes !== undefined) {
            const at = `${quoteName(p)} with ${quoteName(receiptsName)}`;
            let list: unknown;
            try {
              list = strictJsonParse(receiptsBytes.toString("utf8"));
            } catch (e) {
              bad("chain", `${at}: ${quoteName(receiptsName)} does not read as JSON (${errorText(e)})`);
              continue;
            }
            if (!Array.isArray(list)) {
              bad("chain", `${at}: ${quoteName(receiptsName)} is not a JSON list of witness receipts`);
              continue;
            }
            const wv = await verifyAgainstWitness({ ...common, receipts: list, receiptsLabel: "receipts carried in the pack" });
            if (wv.code !== 0) bad("chain", `${at}: ${wv.text.split("\n")[0]}`);
            else add("chain", "PASS", `${at}: ${wv.text.split("\n").join(" | ")}`);
          }
        } catch (e) {
          bad("chain", `${quoteName(p)}: ${errorText(e)}`);
        }
      }
    } finally {
      // The cleanup never replaces the result.
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        lines.push(`NOTE temp folder could not be removed: ${quoteName(dir)}`);
      }
    }
    return done();
  };
  try {
    return await body();
  } catch (e) {
    bad("zip", `unexpected error: ${errorText(e)}`);
    return done();
  }
}
