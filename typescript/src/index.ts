import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { decode, encode, rfc8949EncodeOptions } from "cborg";

export const APP_MANIFEST_SCHEMA = "bsv8.app-manifest";
export const APP_MANIFEST_VERSION = 1;
export const APP_MANIFEST_SIGN_DOMAIN = "bsv8.app-manifest.v1";
export const APP_MANIFEST_MAX_ICON_BYTES = 256 * 1024;
export const APP_MANIFEST_MAX_RESOURCES = 100000;
export const MASTERSEED_BLOCK_SIZE = 256 * 1024;

export class AppManifestError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AppManifestError";
    this.code = code;
  }
}
const invalid = (m: string) => new AppManifestError("invalid_manifest", m);
const badSig = (m: string) => new AppManifestError("invalid_signature", m);

export interface AppManifestIcon {
  mediaType: string;
  data: Uint8Array;
}
export interface AppManifestResource {
  seed: Uint8Array;
  mime: string;
  size: number;
}
export interface AppManifest {
  appPublicKey: Uint8Array;
  appVersion: string;
  name: string;
  description: string;
  icon: AppManifestIcon;
  entry: Uint8Array;
  resources: AppManifestResource[];
  signature: Uint8Array;
}

/** MasterSeed seed bytes and Seed Hash for file bytes (256 KiB blocks). */
export function seedOfBytes(data: Uint8Array): { seed: Uint8Array; seedHash: Uint8Array; seedHashHex: string } {
  const blocks: Uint8Array[] = [];
  for (let off = 0; off < data.length; off += MASTERSEED_BLOCK_SIZE) {
    blocks.push(sha256(data.subarray(off, Math.min(off + MASTERSEED_BLOCK_SIZE, data.length))));
  }
  const seed = concatBytes(blocks);
  const seedHash = sha256(seed);
  return { seed, seedHash, seedHashHex: bytesToHex(seedHash) };
}
export function seedHashOfBytes(data: Uint8Array): string {
  return seedOfBytes(data).seedHashHex;
}
/** 应用单 Seed Hash：最终 signed CBOR 字节的 MasterSeed Seed Hash。 */
export function manifestSeedHashHex(raw: Uint8Array): string {
  parseAppManifest(raw);
  return seedOfBytes(raw).seedHashHex;
}
function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
export function resourceSeedHashHex(seed: Uint8Array): string {
  return bytesToHex(sha256(seed));
}

const APP_VERSION_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
export function validateAppVersion(value: unknown): string {
  if (typeof value !== "string" || !APP_VERSION_RE.test(value)) {
    throw invalid("appVersion 为三段非负十进制整数（无前导零）");
  }
  for (const part of value.split(".")) {
    if (part.length > 18) throw invalid("appVersion 段过长");
  }
  return value;
}
/** 比较三段版本：逐段数值比较；三段均须已通过 validateAppVersion。 */
export function compareAppVersions(a: string, b: string): number {
  const pa = validateAppVersion(a).split(".");
  const pb = validateAppVersion(b).split(".");
  for (let i = 0; i < 3; i++) {
    if (pa[i].length !== pb[i].length) return pa[i].length < pb[i].length ? -1 : 1;
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}
export function assertAppPublicKeyHex(value: unknown): string {
  if (typeof value !== "string" || !/^(02|03)[0-9a-f]{64}$/.test(value)) {
    throw invalid("appPublicKeyHex 非小写压缩公钥");
  }
  try { secp256k1.getPublicKey ?? undefined; } catch { /* noop */ }
  return value;
}
function assertPubKey(bytes: Uint8Array): void {
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw invalid("appPublicKey 非小写压缩公钥字节");
  }
  try {
    // Point.fromHex 验证曲线点（通过 verify 路径的实际运算间接验证）：
    secp256k1.verify(new Uint8Array(64), sha256(new Uint8Array(0)), bytes, { prehash: false, format: "compact", lowS: true });
  } catch (e) {
    if (e instanceof AppManifestError) throw e;
    // verify 对无效点抛错 → 非法公钥；对合法点返回 false 不抛错。
    // noble 对不在曲线上的点在解析时抛错，归一化处理：
    if (e instanceof Error && /point|curve|invalid/i.test(e.message)) throw invalid("appPublicKey 不在曲线上");
    throw e;
  }
}
function validateText(value: unknown, maxCP: number, allowEmpty: boolean, field: string): string {
  if (typeof value !== "string") throw invalid(`${field} 非文本`);
  if (!allowEmpty && value === "") throw invalid(`${field} 为空`);
  if (value.trim() !== value) throw invalid(`${field} 未去首尾空白`);
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) throw invalid(`${field} 含控制字符`);
    if (cp >= 0xd800 && cp <= 0xdfff) throw invalid(`${field} 含代理项`);
  }
  if ([...value].length > maxCP) throw invalid(`${field} 超长`);
  return value;
}

function sortResources(resources: AppManifestResource[]): AppManifestResource[] {
  return [...resources].sort((a, b) => {
    const ha = resourceSeedHashHex(a.seed);
    const hb = resourceSeedHashHex(b.seed);
    if (ha !== hb) return ha < hb ? -1 : 1;
    return a.mime < b.mime ? -1 : a.mime > b.mime ? 1 : 0;
  });
}

function validateFields(m: Omit<AppManifest, "signature">): void {
  assertPubKey(m.appPublicKey);
  validateAppVersion(m.appVersion);
  validateText(m.name, 120, false, "name");
  validateText(m.description, 2000, true, "description");
  if (!["image/png", "image/jpeg", "image/webp"].includes(m.icon.mediaType)) {
    throw invalid("icon mediaType 仅限 png/jpeg/webp");
  }
  if (!(m.icon.data instanceof Uint8Array) || m.icon.data.length === 0 || m.icon.data.length > APP_MANIFEST_MAX_ICON_BYTES) {
    throw invalid("icon data 大小非法");
  }
  if (!(m.entry instanceof Uint8Array) || m.entry.length !== 32) throw invalid("entry 非 32 字节 Seed Hash");
  if (!Array.isArray(m.resources) || m.resources.length === 0 || m.resources.length > APP_MANIFEST_MAX_RESOURCES) {
    throw invalid("resources 数量非法");
  }
  const seen = new Set<string>();
  const byHash = new Map<string, AppManifestResource>();
  let entryHTML = false;
  for (const r of m.resources) {
    if (!(r.seed instanceof Uint8Array) || r.seed.length % 32 !== 0) throw invalid("seed 长度非 32 倍数");
    if (!Number.isSafeInteger(r.size) || r.size < 0) throw invalid("size 非安全非负整数");
    if (typeof r.mime !== "string" || r.mime === "" || r.mime.length > 256 || !/^[\x21-\x7e]+$/.test(r.mime)) {
      throw invalid("mime 非法");
    }
    const h = resourceSeedHashHex(r.seed);
    const key = `${h}\n${r.mime}`;
    if (seen.has(key)) throw invalid("重复 hash+mime 资源");
    seen.add(key);
    const prev = byHash.get(h);
    if (prev) {
      if (prev.seed.length !== r.seed.length || prev.size !== r.size || !prev.seed.every((v, i) => v === r.seed[i])) {
        throw invalid("同哈希 seed/size 不一致");
      }
    } else byHash.set(h, r);
    if (h === bytesToHex(m.entry) && r.mime === "text/html") entryHTML = true;
  }
  if (!entryHTML) throw invalid("entry 缺少 text/html 资源");
}

type CborMap = { [key: string]: unknown };
function unsignedMap(m: Omit<AppManifest, "signature">): CborMap {
  return {
    schema: APP_MANIFEST_SCHEMA,
    version: APP_MANIFEST_VERSION,
    appPublicKey: m.appPublicKey,
    appVersion: m.appVersion,
    name: m.name,
    description: m.description,
    icon: { data: m.icon.data, mediaType: m.icon.mediaType },
    entry: m.entry,
    resources: m.resources.map((r) => ({ mime: r.mime, seed: r.seed, size: r.size })),
  };
}
function encodeMap(map: CborMap): Uint8Array {
  return encode(map, rfc8949EncodeOptions);
}
function signDigest(unsigned: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode(APP_MANIFEST_SIGN_DOMAIN);
  const input = concatBytes([domain, new Uint8Array([0]), unsigned]);
  return sha256(input);
}

/**
 * 签名应用单，返回最终 CBOR 字节。输入资源会按规范排序回填到 m.resources。
 */
export function signAppManifest(
  input: Omit<AppManifest, "signature"> | AppManifest,
  privateKeyHexOrBytes: string | Uint8Array,
): { raw: Uint8Array; manifest: AppManifest } {
  const m: AppManifest = { ...(input as AppManifest), resources: sortResources(input.resources) };
  validateFields(m);
  const unsigned = encodeMap(unsignedMap(m));
  const priv = typeof privateKeyHexOrBytes === "string" ? hexToBytes(privateKeyHexOrBytes) : privateKeyHexOrBytes;
  if (priv.length !== 32) throw invalid("私钥长度非法");
  const derivedPub = secp256k1.getPublicKey(priv, true);
  if (!bytesEqual(derivedPub, m.appPublicKey)) throw invalid("私钥与 appPublicKey 不一致");
  const sig = secp256k1.sign(signDigest(unsigned), priv, { prehash: false, lowS: true });
  const signature = new Uint8Array(sig);
  if (signature.length !== 64) throw invalid("签名长度非法");
  const full: AppManifest = { ...m, signature };
  const raw = encodeMap({ ...unsignedMap(m), signature });
  // 回读自检
  parseAppManifest(raw);
  return { raw, manifest: full };
}

function asMap(v: unknown, field: string): CborMap {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw invalid(`${field} 非 map`);
  return v as CborMap;
}
function exactKeys(map: CborMap, keys: string[], field: string): void {
  const actual = Object.keys(map).sort();
  const want = [...keys].sort();
  if (JSON.stringify(actual) !== JSON.stringify(want)) throw invalid(`${field} 字段集不符`);
}
function asBytes(v: unknown, field: string): Uint8Array {
  if (!(v instanceof Uint8Array)) throw invalid(`${field} 非字节串`);
  return v;
}
function asText(v: unknown, field: string): string {
  if (typeof v !== "string") throw invalid(`${field} 非文本`);
  return v;
}

/** 严格解码并验签。拒绝非规范编码、重复键、未知字段、错误顺序与签名。 */
export function parseAppManifest(raw: Uint8Array): AppManifest {
  if (!(raw instanceof Uint8Array) || raw.length === 0) throw invalid("应用单为空");
  let decoded: unknown;
  try {
    decoded = decode(raw);
  } catch {
    throw invalid("CBOR 解码失败");
  }
  const top = decoded instanceof Map ? mapToObject(decoded) : asMap(decoded, "顶层");
  exactKeys(top, ["schema", "version", "appPublicKey", "appVersion", "name", "description", "icon", "entry", "resources", "signature"], "顶层");
  if (asText(top.schema, "schema") !== APP_MANIFEST_SCHEMA) throw invalid("schema 不符");
  if (top.version !== APP_MANIFEST_VERSION) throw invalid("version 不符");
  const icon = asMap(top.icon, "icon");
  exactKeys(icon, ["data", "mediaType"], "icon");
  if (!Array.isArray(top.resources)) throw invalid("resources 非数组");
  const resources: AppManifestResource[] = top.resources.map((item, i) => {
    const rm = asMap(item, `resources[${i}]`);
    exactKeys(rm, ["mime", "seed", "size"], `resources[${i}]`);
    const size = rm.size;
    if (typeof size !== "number") throw invalid(`resources[${i}].size 非数值（负数/浮点拒绝）`);
    return { seed: asBytes(rm.seed, "seed"), mime: asText(rm.mime, "mime"), size };
  });
  const manifest: AppManifest = {
    appPublicKey: asBytes(top.appPublicKey, "appPublicKey"),
    appVersion: asText(top.appVersion, "appVersion"),
    name: asText(top.name, "name"),
    description: asText(top.description, "description"),
    icon: { mediaType: asText(icon.mediaType, "icon.mediaType"), data: asBytes(icon.data, "icon.data") },
    entry: asBytes(top.entry, "entry"),
    resources,
    signature: asBytes(top.signature, "signature"),
  };
  if (manifest.signature.length !== 64) throw invalid("signature 非 64 字节");
  validateFields(manifest);
  // 顺序必须已规范
  const sorted = sortResources(resources);
  for (let i = 0; i < resources.length; i++) {
    if (sorted[i].mime !== resources[i].mime || resourceSeedHashHex(sorted[i].seed) !== resourceSeedHashHex(resources[i].seed)) {
      throw invalid("resources 顺序非规范");
    }
  }
  // 规范重编码必须逐字节相等（拒绝尾随数据、非最短编码、不定长等）
  const reencoded = encodeMap({ ...unsignedMap(manifest), signature: manifest.signature });
  if (!bytesEqual(reencoded, raw)) throw invalid("非规范 CBOR 编码");
  const unsigned = encodeMap(unsignedMap(manifest));
  let ok = false;
  try {
    ok = secp256k1.verify(manifest.signature, signDigest(unsigned), manifest.appPublicKey, { prehash: false, format: "compact", lowS: true });
  } catch {
    throw badSig("签名或公钥非法");
  }
  if (!ok) throw badSig("验签失败");
  return manifest;
}
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
function mapToObject(m: Map<unknown, unknown>): CborMap {
  const out: CborMap = {};
  for (const [k, v] of m) {
    if (typeof k !== "string") throw invalid("CBOR map 键非文本");
    out[k] = normalize(v);
  }
  return out;
}
function normalize(v: unknown): unknown {
  if (v instanceof Map) return mapToObject(v);
  if (Array.isArray(v)) return v.map(normalize);
  return v;
}

/** 按 Seed Hash（32 字节）取资源记录；同哈希多 MIME 返回全部。 */
export function resourcesBySeedHash(manifest: AppManifest, seedHash: Uint8Array): AppManifestResource[] {
  const hex = bytesToHex(seedHash);
  return manifest.resources.filter((r) => resourceSeedHashHex(r.seed) === hex);
}
/** 按完整字节核对单个资源：大小与 Seed（含完整种子字节）一致才通过。 */
export function verifyResourceBytes(resource: AppManifestResource, data: Uint8Array): void {
  if (data.length !== resource.size) throw invalid("文件大小与应用单声明不一致");
  const { seed } = seedOfBytes(data);
  if (!bytesEqual(seed, resource.seed)) throw invalid("文件 Seed 与应用单不一致");
}
