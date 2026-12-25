import { createSocket } from 'node:dgram';
import { randomInt } from 'node:crypto';
import { getServers } from 'node:dns';
import { isIP } from 'node:net';

/**
 * HTTPS record (TYPE65, RFC 9460) over raw UDP: node:dns has no call for it.
 * Only the record types and parameters the DNS line reports are decoded. Every
 * failure (timeout, truncation, a refusal, malformed bytes) is `null` = "not
 * evaluated"; an empty list is the only "no record" answer.
 */
export interface HttpsRecord {
  /** 0 = alias mode (the record points to `target`), 1 or more = service mode. */
  priority: number;
  /** Target name without the trailing dot; `.` = the queried name itself. */
  target: string;
  alpn: string[];
  ipv4hint: string[];
  ipv6hint: string[];
  /** True when the record carries an Encrypted Client Hello config. */
  ech: boolean;
}

/** Looks up the HTTPS records of a name; null = not evaluated. The seam scanDns takes. */
export type HttpsLookup = (domain: string) => Promise<HttpsRecord[] | null>;

const TYPE_HTTPS = 65;
const TYPE_OPT = 41;
const CLASS_IN = 1;
export const HTTPS_QUERY_TIMEOUT_MS = 2000;

/** Query packet for the HTTPS records of `name`, with an EDNS0 OPT record: an
 *  answer with an ECH config and address hints does not fit in 512 bytes. */
export function buildHttpsQuery(name: string, id: number): Buffer {
  const labels = name.replace(/\.$/, '').split('.').map((l) => Buffer.from(l, 'ascii'));
  if (labels.some((l) => l.length === 0 || l.length > 63)) throw new Error(`invalid DNS name: ${name}`);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // recursion desired
  header.writeUInt16BE(1, 4); // one question
  header.writeUInt16BE(1, 10); // one additional record (OPT)
  const qname = Buffer.concat([...labels.flatMap((l) => [Buffer.from([l.length]), l]), Buffer.from([0])]);
  const question = Buffer.from([0, TYPE_HTTPS, 0, CLASS_IN]);
  const opt = Buffer.from([0, 0, TYPE_OPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]); // root name, UDP size 1232
  return Buffer.concat([header, qname, question, opt]);
}

/** Reads a possibly compressed name; `next` is the offset after it. Throws on malformed input. */
function readName(msg: Buffer, start: number): { name: string; next: number } {
  const labels: string[] = [];
  let pos = start;
  let next = -1;
  for (let steps = 0; steps < 128; steps++) {
    const len = msg.readUInt8(pos);
    if ((len & 0xc0) === 0xc0) {
      if (next < 0) next = pos + 2;
      pos = msg.readUInt16BE(pos) & 0x3fff;
      continue;
    }
    if (len > 63) throw new Error('bad label');
    pos++;
    if (len === 0) return { name: labels.join('.') || '.', next: next < 0 ? pos : next };
    if (pos + len > msg.length) throw new Error('label past the end');
    labels.push(msg.toString('latin1', pos, pos + len));
    pos += len;
  }
  throw new Error('name too long');
}

function ipv6Text(b: Buffer): string {
  const groups = Array.from({ length: 8 }, (_, i) => b.readUInt16BE(i * 2).toString(16));
  // The URL parser writes the canonical RFC 5952 form.
  return new URL(`http://[${groups.join(':')}]`).hostname.slice(1, -1);
}

/** SVCB RDATA at `start`..`end` of the message. Throws on malformed input. */
function parseSvcbRdata(msg: Buffer, start: number, end: number): HttpsRecord {
  const { name, next } = readName(msg, start + 2);
  const rec: HttpsRecord = { priority: msg.readUInt16BE(start), target: name, alpn: [], ipv4hint: [], ipv6hint: [], ech: false };
  let pos = next;
  while (pos < end) {
    const key = msg.readUInt16BE(pos);
    const len = msg.readUInt16BE(pos + 2);
    pos += 4;
    if (pos + len > end) throw new Error('parameter past the record');
    const value = msg.subarray(pos, pos + len);
    pos += len;
    if (key === 1) {
      for (let i = 0; i < value.length; i += 1 + value[i]) {
        if (i + 1 + value[i] > value.length) throw new Error('alpn id past the parameter');
        rec.alpn.push(value.toString('latin1', i + 1, i + 1 + value[i]));
      }
    } else if (key === 4) {
      if (len % 4 !== 0) throw new Error('bad ipv4hint');
      for (let i = 0; i < len; i += 4) rec.ipv4hint.push([...value.subarray(i, i + 4)].join('.'));
    } else if (key === 5) {
      rec.ech = len > 0;
    } else if (key === 6) {
      if (len % 16 !== 0) throw new Error('bad ipv6hint');
      for (let i = 0; i < len; i += 16) rec.ipv6hint.push(ipv6Text(value.subarray(i, i + 16)));
    }
  }
  if (pos !== end) throw new Error('record length mismatch');
  return rec;
}

/**
 * HTTPS records of a response, lowest priority first. `[]` = the server
 * answered and there is no such record; null = not evaluated (another query's
 * id, not a response, truncated, an error code, malformed bytes).
 */
export function parseHttpsResponse(msg: Buffer, id: number): HttpsRecord[] | null {
  try {
    const flags = msg.readUInt16BE(2);
    const truncated = (flags & 0x0200) !== 0;
    if (msg.readUInt16BE(0) !== id || (flags & 0x8000) === 0 || truncated || (flags & 0x000f) !== 0) return null;
    let pos = 12;
    for (let i = msg.readUInt16BE(4); i > 0; i--) pos = readName(msg, pos).next + 4;
    const out: HttpsRecord[] = [];
    for (let i = msg.readUInt16BE(6); i > 0; i--) {
      pos = readName(msg, pos).next;
      const type = msg.readUInt16BE(pos);
      const cls = msg.readUInt16BE(pos + 2);
      const len = msg.readUInt16BE(pos + 8);
      pos += 10;
      if (pos + len > msg.length) return null;
      if (type === TYPE_HTTPS && cls === CLASS_IN) out.push(parseSvcbRdata(msg, pos, pos + len));
      pos += len;
    }
    return out.sort((a, b) => a.priority - b.priority);
  } catch {
    return null;
  }
}

/** `1.1.1.1`, `1.1.1.1:5353`, `2606:4700::1111`, `[2606:4700::1111]:53` → address and port. */
export function splitDnsServer(server: string): { address: string; port: number } | null {
  if (isIP(server) !== 0) return { address: server, port: 53 };
  const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(server) ?? /^([^:]+):(\d+)$/.exec(server);
  if (!m || isIP(m[1]) === 0) return null;
  return { address: m[1], port: m[2] === undefined ? 53 : Number(m[2]) };
}

/** Ask `dnsServer` (default: the first configured resolver) for the HTTPS
 *  records of `domain`. Never rejects; null = not evaluated. */
export function queryHttps(domain: string, dnsServer?: string, timeoutMs = HTTPS_QUERY_TIMEOUT_MS): Promise<HttpsRecord[] | null> {
  return new Promise((resolve) => {
    let finish: (r: HttpsRecord[] | null) => void = resolve;
    try {
      const server = splitDnsServer(dnsServer ?? getServers()[0] ?? '');
      if (!server) { resolve(null); return; }
      const id = randomInt(0x10000);
      const query = buildHttpsQuery(domain, id);
      const socket = createSocket(isIP(server.address) === 6 ? 'udp6' : 'udp4');
      const timer = setTimeout(() => finish(null), timeoutMs);
      finish = (r) => {
        finish = () => {};
        clearTimeout(timer);
        socket.close();
        resolve(r);
      };
      socket.on('error', () => finish(null));
      // A datagram that is not the answer to this query is ignored, not believed.
      socket.on('message', (msg) => { if (msg.length >= 12 && msg.readUInt16BE(0) === id) finish(parseHttpsResponse(msg, id)); });
      // Connected: the kernel drops datagrams of any other sender.
      socket.connect(server.port, server.address, () => {
        socket.send(query, (err) => { if (err) finish(null); });
      });
    } catch {
      finish(null);
    }
  });
}

/** `HTTPS: alpn h3,h2 · ECH · ip hints`; null when there is no record or it was not evaluated. */
export function httpsRecordLine(records: HttpsRecord[] | undefined): string | null {
  const first = records?.[0];
  if (!first) return null;
  const parts: string[] = [];
  if (first.priority === 0) parts.push(`alias to ${first.target}`);
  else if (first.target !== '.') parts.push(`target ${first.target}`);
  if (first.alpn.length) parts.push(`alpn ${first.alpn.join(',')}`);
  if (first.ech) parts.push('ECH');
  if (first.ipv4hint.length || first.ipv6hint.length) parts.push('ip hints');
  if (parts.length === 0) parts.push('present');
  if (records.length > 1) parts.push(`+${records.length - 1} more`);
  return `HTTPS: ${parts.join(' · ')}`;
}
