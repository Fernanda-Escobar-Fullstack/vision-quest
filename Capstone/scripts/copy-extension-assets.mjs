import { cp, mkdir, rm, writeFile } from "node:fs/promises";
import { deflateSync } from "node:zlib";

const media = "extension/media";
await mkdir(media, { recursive: true });
await rm(`${media}/docs`, { recursive: true, force: true });
await cp("docs/site/dist", `${media}/docs`, { recursive: true, force: true });
await cp("docs/site/dist/verifiers.json", `${media}/verifiers.json`, { force: true });
await cp("src", `${media}/toolchain/src`, { recursive: true, force: true });
await writeFile(`${media}/toolchain/package.json`, JSON.stringify({ type: "module", private: true }, null, 2) + "\n");
await cp("LICENSE", "extension/LICENSE", { force: true });

const width = 128, height = 128, pixels = Buffer.alloc((width * 4 + 1) * height);
const inside = (x, y, points) => { let value = false; for (let i = 0, j = points.length - 1; i < points.length; j = i++) { const [xi, yi] = points[i], [xj, yj] = points[j]; if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) value = !value; } return value; };
const outer = [[24, 18], [104, 18], [123, 47], [96, 70], [83, 113], [45, 113], [32, 70], [5, 47]];
const inner = [[27, 24], [101, 24], [115, 46], [90, 65], [78, 106], [50, 106], [38, 65], [13, 46]];
for (let y = 0; y < height; y++) {
  const row = y * (width * 4 + 1); pixels[row] = 0;
  for (let x = 0; x < width; x++) {
    const offset = row + 1 + x * 4, distance = Math.hypot(x - 64, y - 59);
    let color = [248, 248, 232, 255];
    if (inside(x, y, outer)) color = [5, 7, 5, 255];
    if (inside(x, y, inner)) color = [9, 174 + Math.floor(y / 8), 31, 255];
    if (inside(x, y, inner) && y > 29 && y < 36) color = [255, 249, 163, 255];
    if (inside(x, y, inner) && distance > 24 && distance < 36) color = [5, 7, 5, 255];
    if (inside(x, y, inner) && distance > 27 && distance < 33) color = [255, 37, 37, 255];
    if (x > 66 && x < 96 && y > 59 && y < 96 && Math.abs(y - x + 14) < 8) color = [5, 7, 5, 255];
    if (x > 69 && x < 92 && y > 62 && y < 92 && Math.abs(y - x + 14) < 4) color = [255, 37, 37, 255];
    pixels.set(color, offset);
  }
}
const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = data => { let crc = 0xffffffff; for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8); return (crc ^ 0xffffffff) >>> 0; };
const chunk = (name, data) => { const type = Buffer.from(name), size = Buffer.alloc(4), checksum = Buffer.alloc(4); size.writeUInt32BE(data.length); checksum.writeUInt32BE(crc32(Buffer.concat([type, data]))); return Buffer.concat([size, type, data, checksum]); };
const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr.set([8, 6, 0, 0, 0], 8);
await writeFile("extension/resources/icon.png", Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(pixels)), chunk("IEND", Buffer.alloc(0))]));
console.log("Extension assets copied and icon generated");
