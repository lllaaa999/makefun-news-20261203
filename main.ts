// Deterministic entry runner for make.fun `news-image-20261203`
// Node 22 standard library only — zero network, zero clock, zero randomness.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_BYTES = 1_048_576;
const MAX_DIMENSION = 1024;
const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

// Precomputed IEEE 802.3 CRC-32 lookup table for PNG chunk integrity checks.
const CRC32_TABLE = buildCrc32Table();

function buildCrc32Table(): Uint32Array {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
}

function computeCrc32(bytes: Uint8Array, start: number, end: number): number {
  let crc = 0xffffffff;
  for (let i = start; i < end; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

interface ImageProbe {
  format: 'png' | 'jpeg';
  width: number;
  height: number;
  chunkCount?: number;
  crcValid?: boolean;
}

function readU32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0
  );
}

function readU16BE(buf: Uint8Array, offset: number): number {
  return (buf[offset]! << 8) | buf[offset + 1]!;
}

function inspectPng(data: Uint8Array): ImageProbe | null {
  if (data.length < 33) return null;
  for (let i = 0; i < PNG_MAGIC.length; i += 1) {
    if (data[i] !== PNG_MAGIC[i]) return null;
  }

  let cursor = 8;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIdat = false;
  let sawIend = false;
  let chunkCount = 0;
  let crcValid = true;

  while (cursor + 12 <= data.length) {
    const length = readU32BE(data, cursor);
    const typeStart = cursor + 4;
    const dataStart = cursor + 8;
    const crcStart = dataStart + length;
    const nextCursor = crcStart + 4;
    if (nextCursor > data.length) return null;

    const expectedCrc = readU32BE(data, crcStart);
    const actualCrc = computeCrc32(data, typeStart, crcStart);
    if (expectedCrc !== actualCrc) {
      crcValid = false;
    }

    const chunkType = String.fromCharCode(
      data[typeStart]!,
      data[typeStart + 1]!,
      data[typeStart + 2]!,
      data[typeStart + 3]!,
    );

    if (chunkCount === 0) {
      if (chunkType !== 'IHDR' || length !== 13) return null;
      width = readU32BE(data, dataStart);
      height = readU32BE(data, dataStart + 4);
      sawIhdr = true;
    } else if (chunkType === 'IDAT') {
      sawIdat = true;
    }

    chunkCount += 1;
    cursor = nextCursor;

    if (chunkType === 'IEND') {
      if (length !== 0) return null;
      sawIend = true;
      break;
    }
  }

  if (!sawIhdr || !sawIdat || !sawIend || cursor !== data.length) return null;
  return { format: 'png', width, height, chunkCount, crcValid };
}

function inspectJpeg(data: Uint8Array): ImageProbe | null {
  if (data.length < 4 || data[0] !== 0xff || data[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 4 <= data.length && data[offset] === 0xff) {
    while (offset < data.length && data[offset] === 0xff) offset += 1;
    if (offset >= data.length) return null;
    const marker = data[offset]!;
    offset += 1;

    if (marker === 0xd9 || marker === 0xda) return null;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (offset + 2 > data.length) return null;

    const segLen = readU16BE(data, offset);
    if (segLen < 2 || offset + segLen > data.length) return null;

    const isSof =
      marker >= 0xc0 &&
      marker <= 0xcf &&
      marker !== 0xc4 &&
      marker !== 0xc8 &&
      marker !== 0xcc;
    if (isSof && segLen >= 7) {
      return {
        format: 'jpeg',
        height: readU16BE(data, offset + 3),
        width: readU16BE(data, offset + 5),
      };
    }
    offset += segLen;
  }
  return null;
}

function verifyPayload(payload: Uint8Array): string[] {
  const issues: string[] = [];
  if (payload.byteLength === 0) {
    issues.push('entry.png is empty (0 bytes).');
    return issues;
  }
  if (payload.byteLength > MAX_BYTES) {
    issues.push(`entry.png exceeds 1 MiB limit: ${payload.byteLength} bytes.`);
  }
  const probe = inspectPng(payload) ?? inspectJpeg(payload);
  if (!probe) {
    issues.push('entry.png is not a complete valid PNG or JPEG image.');
    return issues;
  }
  if (probe.format === 'png' && probe.crcValid === false) {
    issues.push('entry.png failed PNG chunk CRC-32 checksum verification.');
  }
  if (
    probe.width < 1 ||
    probe.height < 1 ||
    probe.width > MAX_DIMENSION ||
    probe.height > MAX_DIMENSION
  ) {
    issues.push(
      `entry.png dimensions ${probe.width}x${probe.height} exceed ${MAX_DIMENSION}x${MAX_DIMENSION}.`,
    );
  }
  return issues;
}

function main(): void {
  const repoRoot = dirname(fileURLToPath(import.meta.url));
  const sourcePath = join(repoRoot, 'entry.png');
  const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
  const targetPath = join(outDir, 'entry.png');

  const imageBytes = readFileSync(sourcePath);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(targetPath, imageBytes);

  const issues = verifyPayload(imageBytes);
  for (const issue of issues) {
    console.error(`[entry-check] ${issue}`);
  }
}

main();
