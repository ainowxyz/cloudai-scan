/**
 * Zero-dependency AWS Signature Version 4 (SigV4) signer using Web Crypto API
 * so it runs identically in Cloudflare Workers and Node 22.
 */

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const enc = new TextEncoder();

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(data: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(data)));
}

async function hmacSha256(key: ArrayBuffer | Uint8Array, msg: string): Promise<ArrayBuffer> {
  const raw = key instanceof Uint8Array ? key.slice().buffer : key;
  const cryptoKey = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", cryptoKey, enc.encode(msg));
}

function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function canonicalUri(pathname: string): string {
  // Non-S3 AWS services (including Bedrock) require SigV4 double URI-encoding of path segments:
  // URL.pathname is already wire-encoded (e.g. %3A in an ARN), so encoding each segment once more
  // produces %253A in the canonical request.
  return pathname
    .split("/")
    .map((seg) => encodeRfc3986(seg))
    .join("/");
}

function canonicalQuery(searchParams: URLSearchParams): string {
  const entries: [string, string][] = [];
  searchParams.forEach((v, k) => {
    entries.push([encodeRfc3986(k), encodeRfc3986(v)]);
  });
  entries.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return entries.map(([k, v]) => `${k}=${v}`).join("&");
}

function formatAmzDate(now: Date): { amzDate: string; dateStamp: string } {
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

export async function signAwsGetHeaders(opts: {
  url: string;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}): Promise<Record<string, string>> {
  const u = new URL(opts.url);
  const { amzDate, dateStamp } = formatAmzDate(opts.now ?? new Date());
  const headerEntries: [string, string][] = [
    ["host", u.host],
    ["x-amz-date", amzDate],
  ];
  if (opts.sessionToken) {
    headerEntries.push(["x-amz-security-token", opts.sessionToken]);
  }
  headerEntries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const canonicalHeaders = headerEntries.map(([k, v]) => `${k}:${v.trim()}\n`).join("");
  const signedHeaders = headerEntries.map(([k]) => k).join(";");
  const canonicalRequest = ["GET", canonicalUri(u.pathname), canonicalQuery(u.searchParams), canonicalHeaders, signedHeaders, EMPTY_SHA256].join("\n");

  const scope = `${dateStamp}/${opts.region}/${opts.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");

  const kDate = await hmacSha256(enc.encode(`AWS4${opts.secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256(kDate, opts.region);
  const kService = await hmacSha256(kRegion, opts.service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  const authorization = `AWS4-HMAC-SHA256 Credential=${opts.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return {
    "x-amz-date": amzDate,
    ...(opts.sessionToken ? { "x-amz-security-token": opts.sessionToken } : {}),
    authorization,
  };
}
