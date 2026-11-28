// Default-deny sanitizer (spec §2.2 tables A and B, §5.1). Pure and browser-safe; cli.ts wraps it for stdin/stdout.
// Only allowlisted field paths survive. Unknown action names normalize to "UNKNOWN" (#4), and
// piiFieldsStripped never echoes arbitrary untrusted input key names outside the static OCPP schema.
import type { Iso, OcppVersion } from "./types.js";
import type { Direction, RawRecord } from "./csv.js";

export type Payload = Record<string, unknown>;
export type Frame = [2, string, string, Payload] | [3, string, Payload] | [4, string, string, string, Payload];

export interface CleanRecord {
  chargePointId: string;
  direction: Direction | null; // null only for a reply whose call was never seen
  csmsReceivedAt: Iso | null;
  frame: Frame;
}

export interface Sanitized {
  records: CleanRecord[];
  rejected: string[];
  piiFieldsStripped: Record<string, number>; // "<Action|UNKNOWN>.<req|conf>.<knownPath|__dropped__>" -> count
  /** idTag / idToken values seen in the input, kept in memory only to prove they never reach any output. */
  secrets: Set<string>;
}

// Actions the CSMS sends (1.6J and 2.0.1). Everything else is charger-initiated.
const CSMS_ACTIONS = new Set([
  "CancelReservation", "ChangeAvailability", "ChangeConfiguration", "ClearCache", "ClearChargingProfile",
  "ClearDisplayMessage", "ClearVariableMonitoring", "CostUpdated", "CustomerInformation", "DeleteCertificate",
  "GetBaseReport", "GetChargingProfiles", "GetCompositeSchedule", "GetConfiguration", "GetDiagnostics",
  "GetDisplayMessages", "GetInstalledCertificateIds", "GetLocalListVersion", "GetLog", "GetMonitoringReport",
  "GetReport", "GetTransactionStatus", "GetVariables", "InstallCertificate", "PublishFirmware",
  "RemoteStartTransaction", "RemoteStopTransaction", "RequestStartTransaction", "RequestStopTransaction",
  "ReserveNow", "Reset", "SendLocalList", "SetChargingProfile", "SetDisplayMessage", "SetMonitoringBase",
  "SetMonitoringLevel", "SetNetworkProfile", "SetVariableMonitoring", "SetVariables", "TriggerMessage",
  "UnlockConnector", "UnpublishFirmware", "UpdateFirmware", "CertificateSigned",
]);
export const callDirection = (action: string): Direction => (CSMS_ACTIONS.has(action) ? "csms_to_cp" : "cp_to_csms");

// Complete static catalog of standard OCPP 1.6J + 2.0.1 action names (Finding #4).
const KNOWN_OCPP_ACTIONS = new Set([
  ...CSMS_ACTIONS,
  "Authorize", "BootNotification", "ClearedChargingLimit", "DataTransfer", "DiagnosticsStatusNotification",
  "FirmwareStatusNotification", "Get15118EVCertificate", "GetCertificateStatus", "Heartbeat",
  "LogStatusNotification", "MeterValues", "NotifyChargingLimit", "NotifyCustomerInformation",
  "NotifyDisplayMessages", "NotifyEVChargingNeeds", "NotifyEVChargingSchedule", "NotifyEvent",
  "NotifyMonitoringReport", "NotifyReport", "PublishFirmwareStatusNotification", "ReportChargingProfiles",
  "ReservationStatusUpdate", "SecurityEventNotification", "SignCertificate", "StartTransaction",
  "StatusNotification", "StopTransaction", "TransactionEvent",
]);

export const normalizeActionName = (action: string): string =>
  KNOWN_OCPP_ACTIONS.has(action) ? action : "UNKNOWN";

// Static known OCPP schema field paths safe to name in piiFieldsStripped diagnostics (Finding #4).
// Any input key outside this static schema is bucketed under "<Action|UNKNOWN>.<side>.__dropped__".
const KNOWN_SCHEMA_DROPPED_PATHS = new Set([
  "idTag", "parentIdTag", "idTagInfo.parentIdTag", "idTagInfo.expiryDate", "idTagInfo.status",
  "idToken.idToken", "idToken.type", "idToken.additionalInfo[].additionalIdToken", "idToken.additionalInfo[].type",
  "idTokenInfo.groupIdToken.idToken", "idTokenInfo.groupIdToken.type", "idTokenInfo.cacheExpiryDateTime",
  "idTokenInfo.status", "idTokenInfo.language1", "idTokenInfo.language2", "idTokenInfo.personalMessage.content",
  "info", "vendorId", "data", "messageId", "currentTime", "interval", "status", "statusInfo.reasonCode",
  "statusInfo.additionalInfo", "chargingStation.serialNumber", "chargePointSerialNumber",
  "chargeBoxSerialNumber", "iccid", "imsi", "meterSerialNumber", "meterType", "modem.iccid", "modem.imsi",
  "eventData[].severity", "eventData[].eventId", "eventData[].trigger", "eventData[].eventNotificationType",
  "eventData[].cause", "eventData[].transactionId", "generatedAt", "seqNo", "tbc",
  "remoteStartId", "reservationId", "transactionId", "cableMaxCurrent", "numberOfPhasesUsed",
  "meterValue[].sampledValue[].format", "meterValue[].sampledValue[].measurand",
  "meterValue[].sampledValue[].value", "meterValue[].sampledValue[].unit",
  "meterValue[].sampledValue[].context", "meterValue[].sampledValue[].location",
  "meterValue[].sampledValue[].phase", "meterValue[].sampledValue[].signedMeterValue.signedMeterData",
  "meterValue[].sampledValue[].signedMeterValue.signingMethod",
  "meterValue[].sampledValue[].signedMeterValue.encodingMethod",
  "meterValue[].sampledValue[].signedMeterValue.publicKey",
  "transactionData[].sampledValue[].format", "transactionData[].sampledValue[].measurand",
  "transactionData[].sampledValue[].value", "transactionData[].sampledValue[].unit",
  "transactionData[].sampledValue[].context", "transactionData[].sampledValue[].location",
  "transactionData[].sampledValue[].phase",
  "errorDescription",
]);

const each = (prefix: string, fields: string[]) => fields.map((f) => `${prefix}.${f}`);
const sampled16 = (prefix: string, fields: string[]) => [
  `${prefix}[].timestamp`,
  ...each(`${prefix}[].sampledValue[]`, fields),
];

const PROFILE_16 = [
  "chargingProfileId", "transactionId", "stackLevel", "chargingProfilePurpose", "chargingProfileKind",
  "recurrencyKind", "validFrom", "validTo", "chargingSchedule.duration", "chargingSchedule.startSchedule",
  "chargingSchedule.chargingRateUnit", "chargingSchedule.minChargingRate",
  ...each("chargingSchedule.chargingSchedulePeriod[]", ["startPeriod", "limit", "numberPhases"]),
];
const PROFILE_201 = [
  "id", "stackLevel", "chargingProfilePurpose", "chargingProfileKind", "recurrencyKind", "validFrom", "validTo",
  "transactionId",
  ...each("chargingSchedule[]", ["id", "startSchedule", "duration", "chargingRateUnit", "minChargingRate"]),
  ...each("chargingSchedule[].chargingSchedulePeriod[]", ["startPeriod", "limit", "numberPhases", "phaseToUse"]),
];
const METER_201 = [
  "meterValue[].timestamp",
  ...each("meterValue[].sampledValue[]", [
    "value", "context", "measurand", "phase", "location", "unitOfMeasure.unit", "unitOfMeasure.multiplier",
  ]),
];

type Allow = { req: string[]; conf: string[] };
const ALLOW: Record<OcppVersion, Record<string, Allow>> = {
  "1.6J": {
    StatusNotification: {
      req: ["connectorId", "status", "errorCode", "vendorId", "vendorErrorCode", "timestamp"],
      conf: [],
    },
    Authorize: { req: [], conf: ["idTagInfo.status"] },
    StartTransaction: { req: ["connectorId", "meterStart", "timestamp"], conf: ["transactionId", "idTagInfo.status"] },
    StopTransaction: {
      req: [
        "transactionId", "meterStop", "reason", "timestamp",
        ...sampled16("transactionData", ["value", "context", "measurand", "phase", "location", "unit"]),
      ],
      conf: [],
    },
    RemoteStartTransaction: { req: ["connectorId"], conf: ["status"] },
    RemoteStopTransaction: { req: ["transactionId"], conf: ["status"] },
    BootNotification: { req: ["chargePointVendor", "chargePointModel", "firmwareVersion"], conf: [] },
    ChangeAvailability: { req: ["connectorId", "type"], conf: ["status"] },
    Reset: { req: ["type"], conf: ["status"] },
    UnlockConnector: { req: ["connectorId"], conf: ["status"] },
    SetChargingProfile: { req: ["connectorId", ...each("csChargingProfiles", PROFILE_16)], conf: [] },
    MeterValues: {
      req: ["connectorId", "transactionId", ...sampled16("meterValue", ["value", "measurand", "unit", "phase"])],
      conf: [],
    },
  },
  "2.0.1": {
    StatusNotification: { req: ["evseId", "connectorId", "connectorStatus", "timestamp"], conf: [] },
    NotifyEvent: {
      // D1: `cleared` is allowlisted (boolean, no PII). D2: `severity` is dropped.
      req: each("eventData[]", [
        "timestamp", "actualValue", "techCode", "techInfo", "cleared", "component.name",
        "component.instance", "component.evse.id", "component.evse.connectorId", "variable.name", "variable.instance",
      ]),
      conf: [],
    },
    TransactionEvent: {
      req: [
        "eventType", "timestamp", "triggerReason", "seqNo", "offline", "evse.id", "evse.connectorId",
        "transactionInfo.transactionId", "transactionInfo.chargingState", "transactionInfo.stoppedReason",
        ...METER_201,
      ],
      // D4: idTokenInfo.status is a non-PII status enum needed for ASR.
      conf: ["idTokenInfo.status"],
    },
    Authorize: { req: ["idToken.type"], conf: ["idTokenInfo.status"] },
    RequestStartTransaction: { req: ["evseId"], conf: ["status"] },
    RequestStopTransaction: { req: ["transactionId"], conf: ["status"] },
    BootNotification: {
      req: ["reason", "chargingStation.vendorName", "chargingStation.model", "chargingStation.firmwareVersion"],
      conf: [],
    },
    ChangeAvailability: { req: ["operationalStatus", "evse.id", "evse.connectorId"], conf: ["status"] },
    Reset: { req: ["type", "evseId"], conf: ["status"] },
    UnlockConnector: { req: ["evseId", "connectorId"], conf: ["status"] },
    SetChargingProfile: { req: ["evseId", ...each("chargingProfile", PROFILE_201)], conf: [] },
  },
};

type Rules = { leaf: Set<string>; inner: Set<string> };
const NONE: Rules = { leaf: new Set(), inner: new Set([""]) };

function compile(paths: string[]): Rules {
  const inner = new Set([""]);
  for (const p of paths) for (let i = 0; i < p.length; i++) if (p[i] === "." || p[i] === "[") inner.add(p.slice(0, i));
  return { leaf: new Set(paths), inner };
}
const RULES = Object.fromEntries(
  Object.entries(ALLOW).map(([v, t]) => [
    v,
    Object.fromEntries(Object.entries(t).map(([a, { req, conf }]) => [a, { req: compile(req), conf: compile(conf) }])),
  ]),
) as Record<OcppVersion, Record<string, { req: Rules; conf: Rules }>>;

export const isObj = (v: unknown): v is Payload => typeof v === "object" && v !== null && !Array.isArray(v);

/** Counts every leaf under a dropped value; returns undefined so callers can `return drop(...)`. */
function drop(v: unknown, path: string, strip: (p: string) => void): undefined {
  const kids = Array.isArray(v) ? v.map((x) => [`${path}[]`, x] as const)
    : isObj(v) ? Object.entries(v).map(([k, x]) => [path ? `${path}.${k}` : k, x] as const)
    : [];
  if (kids.length === 0) strip(path);
  for (const [p, x] of kids) drop(x, p, strip);
  return undefined;
}

// D6: MeterValues / transactionData keep only these measurands (omitted defaults to Energy.Active.Import.Register).
const ALLOWED_MEASURANDS = new Set([
  "Energy.Active.Import.Register",
  "Power.Active.Import",
  "Power.Offered",
]);

function clean(v: unknown, path: string, rules: Rules, strip: (p: string) => void): unknown {
  if (Array.isArray(v)) {
    if (!rules.inner.has(path)) return drop(v, path, strip);
    return v.map((x) => clean(x, `${path}[]`, rules, strip)).filter((x) => x !== undefined);
  }
  if (isObj(v)) {
    // Signed meter data (OCMF etc.) can embed the idTag in the signed blob: never let it through.
    const measurand = v.measurand;
    if (
      !rules.inner.has(path) ||
      v.format === "SignedData" ||
      (path.endsWith(".sampledValue[]") &&
        measurand !== undefined &&
        (typeof measurand !== "string" || !ALLOWED_MEASURANDS.has(measurand)))
    ) {
      return drop(v, path, strip);
    }
    const out: Payload = {};
    for (const [k, x] of Object.entries(v)) {
      const c = clean(x, path ? `${path}.${k}` : k, rules, strip);
      if (c !== undefined) out[k] = c;
    }
    return out;
  }
  return rules.leaf.has(path) ? v : drop(v, path, strip);
}

const SECRET_KEYS = new Set(["idTag", "parentIdTag", "idToken", "additionalIdToken"]);
function collectSecrets(v: unknown, out: Set<string>): void {
  if (Array.isArray(v)) v.forEach((x) => collectSecrets(x, out));
  else if (isObj(v))
    for (const [k, x] of Object.entries(v)) {
      if (SECRET_KEYS.has(k) && typeof x === "string" && x) out.add(x);
      collectSecrets(x, out);
    }
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export interface IncrementalLeakChecker {
  hasLeak(item: unknown): boolean;
  hasLeakInText(text: string): boolean;
}

/** O(1)-amortized incremental leak matcher: compiles secrets in append-only batches, never recompiling prior batches. */
export function createIncrementalLeakChecker(secrets: Set<string>): IncrementalLeakChecker {
  let processed = 0;
  const fullRegexes: RegExp[] = [];
  let pending: string[] = [];

  const sync = () => {
    const cur = secrets.size;
    if (cur === processed) return;
    let idx = 0;
    for (const s of secrets) {
      if (idx++ < processed) continue;
      pending.push(JSON.stringify(s).slice(1, -1));
      if (pending.length >= 256) {
        fullRegexes.push(new RegExp(pending.map(escapeRe).join("|")));
        pending = [];
      }
    }
    processed = cur;
  };

  const hasLeakInText = (text: string): boolean => {
    if (secrets.size === 0) return false;
    sync();
    for (let i = 0; i < fullRegexes.length; i++) {
      if (fullRegexes[i]!.test(text)) return true;
    }
    for (let i = 0; i < pending.length; i++) {
      if (text.includes(pending[i]!)) return true;
    }
    return false;
  };

  return {
    hasLeakInText,
    hasLeak: (item: unknown) => (secrets.size === 0 ? false : hasLeakInText(JSON.stringify(item))),
  };
}

export function compileLeakRegexes(secrets: Set<string>): RegExp[] {
  if (secrets.size === 0) return [];
  const needles = [...secrets].map((s) => escapeRe(JSON.stringify(s).slice(1, -1)));
  const regexes: RegExp[] = [];
  for (let i = 0; i < needles.length; i += 1000) {
    regexes.push(new RegExp(needles.slice(i, i + 1000).join("|")));
  }
  return regexes;
}

export function itemHasLeak(item: unknown, regexes: readonly RegExp[]): boolean {
  if (regexes.length === 0) return false;
  const s = JSON.stringify(item);
  return regexes.some((re) => re.test(s));
}

/** Items whose JSON contains any secret value. Must be 0 for a passing run. */
export function countLeaks(items: unknown[], secrets: Set<string>): number {
  if (secrets.size === 0 || items.length === 0) return 0;
  const regexes = compileLeakRegexes(secrets);
  let leaks = 0;
  for (const x of items) {
    if (itemHasLeak(x, regexes)) leaks++;
  }
  return leaks;
}

const HB_RING_LIMIT = 8192;

export interface SanitizerStream {
  push(r: RawRecord): { record: CleanRecord | null; rejectedReason: string | null };
  evict(chargePointId: string, dir: Direction | null, id: string): void;
  readonly piiFieldsStripped: Record<string, number>;
  readonly secrets: Set<string>;
  readonly rejected: string[];
}

function hasAllowedConfKey(p: Payload, rules: Rules): boolean {
  if (rules.leaf.size === 0) return false;
  for (const k of Object.keys(p)) {
    if (k !== "" && (rules.leaf.has(k) || rules.inner.has(k))) return true;
  }
  return false;
}

export function createSanitizer(ocpp: OcppVersion, evictHeartbeats = false): SanitizerStream {
  const piiFieldsStripped: Record<string, number> = {};
  const secrets = new Set<string>();
  const rejected: string[] = [];
  // Direction-aware open calls: `${cp}|${callDir}|${id}` -> safeAction (Finding #14)
  const openCalls = new Map<string, string>();
  const openByCpId = new Map<string, { dir: Direction; action: string }[]>();
  const lastClosedAction = new Map<string, string>(); // `${cp}|${callDir}|${id}` -> last closed safeAction
  const lastClosedByCpId = new Map<string, { dir: Direction; action: string }>();
  const hbRing: { dirKey: string; cpIdKey: string; dir: Direction }[] = [];
  let hbRingHead = 0;

  const removeOpenByCpId = (cpIdKey: string, dir: Direction) => {
    const list = openByCpId.get(cpIdKey);
    if (!list) return;
    const idx = list.findIndex((e) => e.dir === dir);
    if (idx >= 0) list.splice(idx, 1);
    if (list.length === 0) openByCpId.delete(cpIdKey);
  };

  const evictOldHb = (dirKey: string, cpIdKey: string, dir: Direction) => {
    if (!evictHeartbeats) return;
    hbRing.push({ dirKey, cpIdKey, dir });
    if (hbRing.length - hbRingHead > HB_RING_LIMIT) {
      const old = hbRing[hbRingHead++]!;
      if (openCalls.get(old.dirKey) === "Heartbeat") {
        openCalls.delete(old.dirKey);
        removeOpenByCpId(old.cpIdKey, old.dir);
      }
      if (lastClosedAction.get(old.dirKey) === "Heartbeat") lastClosedAction.delete(old.dirKey);
      if (lastClosedByCpId.get(old.cpIdKey)?.action === "Heartbeat") lastClosedByCpId.delete(old.cpIdKey);
      if (hbRingHead > 4096) {
        hbRing.splice(0, hbRingHead);
        hbRingHead = 0;
      }
    }
  };

  const evict = (chargePointId: string, dir: Direction | null, id: string): void => {
    const cpIdKey = `${chargePointId}|${id}`;
    if (dir !== null) {
      openCalls.delete(`${chargePointId}|${dir}|${id}`);
      removeOpenByCpId(cpIdKey, dir);
    } else {
      openCalls.delete(`${chargePointId}|cp_to_csms|${id}`);
      openCalls.delete(`${chargePointId}|csms_to_cp|${id}`);
      openByCpId.delete(cpIdKey);
    }
  };

  const counter = (safeAction: string, side: "req" | "conf") => (p: string) => {
    const k =
      safeAction !== "UNKNOWN" && KNOWN_SCHEMA_DROPPED_PATHS.has(p)
        ? `${safeAction}.${side}.${p}`
        : `${safeAction}.${side}.__dropped__`;
    piiFieldsStripped[k] = (piiFieldsStripped[k] ?? 0) + 1;
  };
  const payload = (p: Payload, safeAction: string, side: "req" | "conf") =>
    clean(p, "", RULES[ocpp][safeAction]?.[side] ?? NONE, counter(safeAction, side)) as Payload;

  const resolveReplyCall = (
    cp: string,
    id: string,
    explicitDir: Direction | null,
    replyPayload?: Payload,
  ): { action: string; direction: Direction | null } => {
    const cpIdKey = `${cp}|${id}`;
    if (explicitDir !== null) {
      const expectedCallDir = flip(explicitDir);
      const dirKey = `${cp}|${expectedCallDir}|${id}`;
      const openAct = openCalls.get(dirKey);
      if (openAct !== undefined) {
        openCalls.delete(dirKey);
        removeOpenByCpId(cpIdKey, expectedCallDir);
        lastClosedAction.set(dirKey, openAct);
        lastClosedByCpId.set(cpIdKey, { dir: expectedCallDir, action: openAct });
        if (openAct === "Heartbeat") evictOldHb(dirKey, cpIdKey, expectedCallDir);
        return { action: openAct, direction: explicitDir };
      }
      const prevAct = lastClosedAction.get(dirKey);
      return { action: prevAct ?? "UNKNOWN", direction: explicitDir };
    }

    const list = openByCpId.get(cpIdKey);
    if (list && list.length > 0) {
      let chosenIdx = list.length - 1;
      if (list.length === 1) {
        chosenIdx = 0;
      } else if (replyPayload !== undefined) {
        const hasKeys = Object.keys(replyPayload).length > 0;
        if (hasKeys) {
          for (let i = list.length - 1; i >= 0; i--) {
            const confRules = RULES[ocpp][list[i]!.action]?.conf ?? NONE;
            if (hasAllowedConfKey(replyPayload, confRules)) {
              chosenIdx = i;
              break;
            }
          }
        } else {
          for (let i = list.length - 1; i >= 0; i--) {
            const confRules = RULES[ocpp][list[i]!.action]?.conf ?? NONE;
            if (confRules.leaf.size === 0) {
              chosenIdx = i;
              break;
            }
          }
        }
      }
      const entry = list.splice(chosenIdx, 1)[0]!;
      if (list.length === 0) openByCpId.delete(cpIdKey);
      const dirKey = `${cp}|${entry.dir}|${id}`;
      openCalls.delete(dirKey);
      lastClosedAction.set(dirKey, entry.action);
      lastClosedByCpId.set(cpIdKey, entry);
      if (entry.action === "Heartbeat") evictOldHb(dirKey, cpIdKey, entry.dir);
      return { action: entry.action, direction: flip(entry.dir) };
    }
    const prev = lastClosedByCpId.get(cpIdKey);
    if (prev) return { action: prev.action, direction: flip(prev.dir) };
    return { action: "UNKNOWN", direction: null };
  };

  const push = (r: RawRecord): { record: CleanRecord | null; rejectedReason: string | null } => {
    collectSecrets(r.frame, secrets);
    const f = r.frame;
    const base = { chargePointId: r.chargePointId, csmsReceivedAt: r.csmsReceivedAt };
    if (!Array.isArray(f) || typeof f[1] !== "string" || !f[1]) {
      rejected.push("malformed OCPP frame");
      return { record: null, rejectedReason: "malformed OCPP frame" };
    }
    const id: string = f[1];
    if (f[0] === 2 && f.length === 4 && typeof f[2] === "string" && f[2] && isObj(f[3])) {
      const rawAction: string = f[2];
      const safeAction = normalizeActionName(rawAction);
      const direction = r.direction ?? callDirection(rawAction);
      const dirKey = `${r.chargePointId}|${direction}|${id}`;
      const cpIdKey = `${r.chargePointId}|${id}`;
      openCalls.set(dirKey, safeAction);
      const list = openByCpId.get(cpIdKey) ?? [];
      const existing = list.find((e) => e.dir === direction);
      if (existing) {
        existing.action = safeAction;
      } else {
        list.push({ dir: direction, action: safeAction });
      }
      openByCpId.set(cpIdKey, list);
      if (safeAction === "Heartbeat") evictOldHb(dirKey, cpIdKey, direction);
      return {
        record: { ...base, direction, frame: [2, id, safeAction, payload(f[3], safeAction, "req")] },
        rejectedReason: null,
      };
    }
    if (f[0] === 3 && f.length === 3 && isObj(f[2])) {
      const { action, direction } = resolveReplyCall(r.chargePointId, id, r.direction, f[2]);
      return {
        record: { ...base, direction, frame: [3, id, payload(f[2], action, "conf")] },
        rejectedReason: null,
      };
    }
    if (f[0] === 4 && (f.length === 4 || f.length === 5) && typeof f[2] === "string") {
      const { direction } = resolveReplyCall(r.chargePointId, id, r.direction);
      if (f[3] !== "" && f[3] !== undefined) {
        piiFieldsStripped["CALLERROR.errorDescription"] = (piiFieldsStripped["CALLERROR.errorDescription"] ?? 0) + 1;
      }
      if (isObj(f[4])) {
        const dropErr = () => {
          piiFieldsStripped["CALLERROR.conf.__dropped__"] = (piiFieldsStripped["CALLERROR.conf.__dropped__"] ?? 0) + 1;
        };
        Object.values(f[4]).forEach((x) => drop(x, "", dropErr));
      }
      return { record: { ...base, direction, frame: [4, id, f[2], "", {}] }, rejectedReason: null };
    }
    rejected.push("malformed OCPP frame");
    return { record: null, rejectedReason: "malformed OCPP frame" };
  };

  return { push, evict, piiFieldsStripped, secrets, rejected };
}

export function sanitize(records: RawRecord[], ocpp: OcppVersion): Sanitized {
  const stream = createSanitizer(ocpp, false);
  const outRecords: CleanRecord[] = [];
  for (const r of records) {
    const res = stream.push(r);
    if (res.record) outRecords.push(res.record);
  }
  return {
    records: outRecords,
    rejected: stream.rejected,
    piiFieldsStripped: stream.piiFieldsStripped,
    secrets: stream.secrets,
  };
}

export const flip = (d: Direction): Direction => (d === "cp_to_csms" ? "csms_to_cp" : "cp_to_csms");
