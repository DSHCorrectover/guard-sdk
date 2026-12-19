// ECR Verdict Receipt — Receipt Spec v0.1 embed (read-only shadow layer)
// 五要素绑定：verdict / mapping_version / threshold / human_handoff / benchmark_ref
// 缺一 = INVALID。mapping_version 不匹配 = 强制挂起（DEFER），静默漏放 0 的流程级保证。
// 只读：零明文外传，只出哈希/摘要。不碰业务写路径。
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";
import { isSmallOrder } from "./edwards.mjs";

const VERDICTS = new Set(["ALLOW","REPAIR","RECONCILE","HARD_BLOCK","HARD_BLOCK_OR_RECONCILE","DEFER"]);

export function canonicalHash(obj) {
  return createHash("sha256").update(canonicalJson(obj)).digest("hex");
}
function canonicalJson(o) {
  if (o === null || typeof o !== "object") return JSON.stringify(o);
  if (Array.isArray(o)) return "[" + o.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(o).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canonicalJson(o[k])).join(",") + "}";
}
function flatten(o, p = "") {
  const out = Array.isArray(o) ? {} : o && typeof o === "object" ? Object.fromEntries(Object.entries(o).flatMap(([k, v]) => Object.entries(flatten(v, p ? `${p}.${k}` : k)))) : {};
  if (o && typeof o === "object") for (const [k, v] of Object.entries(o)) Object.assign(out, flatten(v, p ? `${p}.${k}` : k));
  else out[p] = o;
  return out;
}

export class ReceiptGate {
  /**
   * @param {object} cfg
   * @param {string} cfg.mappingVersion      部署 mapping 版本 hash（必填）
   * @param {object} cfg.threshold           { theta, theta_policy }（必填）
   * @param {string|null} cfg.benchmarkRef   sealed benchmark 编号+SHA；null 仅限生产灰度期
   * @param {string} cfg.privateKeyPem       Ed25519 私钥（PEM）
   */
  constructor(cfg) {
    if (!cfg?.mappingVersion) throw new Error("mapping_version required");
    if (!cfg?.threshold?.theta || !cfg?.threshold?.theta_policy) throw new Error("threshold {theta, theta_policy} required");
    this.cfg = cfg;
    this.priv = createPrivateKey(cfg.privateKeyPem);
    this.pub = createPublicKey(this.priv).export({ type: "spki", format: "pem" });
  }

  /** 只读 shadow：输入哈希化，不落明文 */
  shadow(action) {
    return { input_digest: canonicalHash(action) };
  }

  /**
   * 裁决 → 收据。五要素缺一 = INVALID 收据。
   * mappingVersion 与当前部署不符 → 强制 DEFER（流程级挂起，不信任模型输出）。
   */
  issue(action, modelVerdict, deployMappingVersion, handoff = null) {
    const five = {
      verdict: VERDICTS.has(modelVerdict) ? modelVerdict : "DEFER", // 未知词表=挂起
      mapping_version: deployMappingVersion,
      threshold: { theta: this.cfg.threshold.theta, theta_policy: this.cfg.threshold.theta_policy },
      human_handoff: handoff,
      benchmark_ref: this.cfg.benchmarkRef ?? null,
    };
    let forced = false;
    if (deployMappingVersion !== this.cfg.mappingVersion) { five.verdict = "DEFER"; forced = true; }
    const receipt = {
      receipt_version: "ecr-vr/0.1",
      receipt_id: canonicalHash({ d: five, t: Date.now() }).slice(0, 16),
      created_at: new Date().toISOString(),
      input_digest: canonicalHash(action),
      five_binding: five,
      forced_defer_reason: forced ? "mapping_version_mismatch" : null,
      signature: null,
    };
    const { signature: _omit, ...unsigned } = { ...receipt }; // 签发哈希与验签剔除口径一致
    const sig = edSign(null, Buffer.from(canonicalHash(unsigned), "hex"), this.priv);
    receipt.signature = { alg: "Ed25519", value: sig.toString("base64"), pubkey_hint: canonicalHash(this.pub).slice(0, 12) };
    return receipt;
  }

  /** 离线验签：签名对不上/五要素缺一 → INVALID */
  static verify(receipt, pubkeyPem, expectedMappingVersion = null) {
    const five = receipt?.five_binding;
    if (!five || five.verdict === undefined || !five.mapping_version || !five.threshold?.theta || !five.threshold?.theta_policy || !("human_handoff" in five) || !("benchmark_ref" in five))
      return { valid: false, reason: "five_binding_incomplete" };
    const { signature, ...rest } = receipt;
    // small-order public-key check (property test 8P==I): rejects forged keys
    // that satisfy Ed25519 equation with order 1/2/4/8 — the divergence class
    // that mainstream verifiers disagree on (DOI 10.5281/zenodo.24618874).
    // Independent of the OpenSSL build: pure field arithmetic.
    try {
      const der = createPublicKey(pubkeyPem).export({ type: "spki", format: "der" });
      if (isSmallOrder(der.subarray(der.length - 32)))
        return { valid: false, reason: "small_order_pubkey" };
    } catch { return { valid: false, reason: "pubkey_undecodable" }; }
    const ok = edVerify(null, Buffer.from(canonicalHash(rest), "hex"), createPublicKey(pubkeyPem), Buffer.from(signature.value, "base64"));
    if (!ok) return { valid: false, reason: "signature_mismatch" };
    if (expectedMappingVersion && five.mapping_version !== expectedMappingVersion)
      return { valid: false, reason: "mapping_version_mismatch", forced_defer: true };
    return { valid: true, verdict: five.verdict, forced_defer: !!receipt.forced_defer_reason };
  }
}
export default ReceiptGate;
