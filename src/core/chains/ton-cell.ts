/**
 * TON's data format: cells (up to 1023 bits and 4 references each), their
 * hashes, and bags of cells (BoC), the form in which they travel. Only what
 * ordinary cells need: no exotic cells, no levels.
 *
 * A cell's hash is SHA-256 of its descriptor bytes, its data (padded with a
 * 1 bit and zeros to whole bytes), its references' depths and hashes. That
 * hash is what a wallet's address is made of, what is signed, and what names
 * a message on the network.
 */
import { sha256 } from '@noble/hashes/sha2.js';

export class Cell {
  readonly #hash: Uint8Array;
  readonly depth: number;

  constructor(
    /** The data, left-aligned in bytes; bits after bitLength are zero. */
    readonly data: Uint8Array,
    readonly bitLength: number,
    readonly refs: readonly Cell[] = [],
  ) {
    if (bitLength > 1023 || refs.length > 4) throw new Error('Cell overflow');
    this.depth = refs.length === 0 ? 0 : Math.max(...refs.map((r) => r.depth)) + 1;
    const descriptor = new Uint8Array([refs.length, Math.ceil(bitLength / 8) + Math.floor(bitLength / 8)]);
    const parts: number[] = [...descriptor, ...this.paddedData()];
    for (const ref of refs) parts.push(ref.depth >> 8, ref.depth & 0xff);
    for (const ref of refs) parts.push(...ref.hash());
    this.#hash = sha256(Uint8Array.from(parts));
  }

  /** The data padded as it is hashed and serialized: a 1 bit then zeros when it does not end on a byte. */
  paddedData(): Uint8Array {
    const bytes = this.data.slice(0, Math.ceil(this.bitLength / 8));
    if (this.bitLength % 8 !== 0) bytes[bytes.length - 1]! |= 1 << (7 - (this.bitLength % 8));
    return bytes;
  }

  hash(): Uint8Array {
    return this.#hash;
  }
}

export class Builder {
  #bytes = new Uint8Array(128);
  #bits = 0;
  #refs: Cell[] = [];

  bit(value: boolean | number): this {
    if (this.#bits >= 1023) throw new Error('Cell overflow');
    if (value) this.#bytes[this.#bits >> 3]! |= 1 << (7 - (this.#bits & 7));
    this.#bits++;
    return this;
  }

  /** An unsigned number in exactly `bits` bits, big-endian. */
  uint(value: bigint | number, bits: number): this {
    const v = BigInt(value);
    if (v < 0n || v >= 1n << BigInt(bits)) throw new Error('Value out of range');
    for (let i = bits - 1; i >= 0; i--) this.bit(Number((v >> BigInt(i)) & 1n));
    return this;
  }

  int(value: bigint | number, bits: number): this {
    const v = BigInt(value);
    return this.uint(v < 0n ? (1n << BigInt(bits)) + v : v, bits);
  }

  bytes(data: Uint8Array): this {
    for (const byte of data) this.uint(byte, 8);
    return this;
  }

  /** VarUInteger 16 ("Coins"): the length in bytes in 4 bits, then the bytes. */
  coins(value: bigint): this {
    if (value < 0n) throw new Error('Negative amount');
    if (value === 0n) return this.uint(0, 4);
    const length = Math.ceil(value.toString(16).length / 2);
    if (length > 15) throw new Error('Amount too large');
    return this.uint(length, 4).uint(value, length * 8);
  }

  /** MsgAddress: addr_none (00), or addr_std (10, no anycast, workchain, hash). */
  address(address: { workchain: number; hash: Uint8Array } | null): this {
    if (!address) return this.uint(0, 2);
    return this.uint(2, 2).bit(0).int(address.workchain, 8).bytes(address.hash);
  }

  ref(cell: Cell): this {
    if (this.#refs.length >= 4) throw new Error('Too many references');
    this.#refs.push(cell);
    return this;
  }

  /** Another cell's bits and references, appended. */
  cell(cell: Cell): this {
    for (let i = 0; i < cell.bitLength; i++) this.bit((cell.data[i >> 3]! >> (7 - (i & 7))) & 1);
    for (const ref of cell.refs) this.ref(ref);
    return this;
  }

  end(): Cell {
    return new Cell(this.#bytes.slice(0, Math.ceil(this.#bits / 8)), this.#bits, this.#refs);
  }
}

const BOC_MAGIC = [0xb5, 0xee, 0x9c, 0x72];

/** Reads a bag of cells with one root (as wallets, nodes and indexers write them). */
export function parseBoc(bytes: Uint8Array): Cell {
  let at = 0;
  const read = (n: number) => {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + bytes[at++]!;
    return v;
  };
  if (BOC_MAGIC.some((b, i) => bytes[i] !== b)) throw new Error('Not a bag of cells');
  at = 4;
  const flags = bytes[at++]!;
  const hasIndex = (flags & 0x80) !== 0;
  const size = flags & 0x07;
  const offsetBytes = bytes[at++]!;
  const count = read(size);
  const roots = read(size);
  read(size); // absent
  read(offsetBytes); // total size
  if (roots !== 1) throw new Error('One root expected');
  const root = read(size);
  if (hasIndex) at += count * offsetBytes;
  const raw: { data: Uint8Array; bits: number; refs: number[] }[] = [];
  for (let i = 0; i < count; i++) {
    const d1 = bytes[at++]!;
    const d2 = bytes[at++]!;
    if (d1 & 0x08) throw new Error('Exotic cells are not read');
    if (d1 & 0x10) at += ((d1 >> 5) + 1) * 34; // stored hashes and depths
    const refCount = d1 & 0x07;
    const length = Math.ceil(d2 / 2);
    const data = bytes.slice(at, at + length);
    at += length;
    let bits = length * 8;
    if (d2 % 2 === 1) {
      // The last byte ends with the padding: a 1 bit and zeros.
      const last = data[length - 1]!;
      const trailing = last === 0 ? 8 : Math.log2(last & -last);
      bits = length * 8 - trailing - 1;
      data[length - 1] = last & ~(1 << trailing) & 0xff;
    }
    const refs = Array.from({ length: refCount }, () => read(size));
    raw.push({ data, bits, refs });
  }
  const cells: Cell[] = new Array(count);
  for (let i = count - 1; i >= 0; i--) {
    const { data, bits, refs } = raw[i]!;
    if (refs.some((r) => r <= i)) throw new Error('References must point forward');
    cells[i] = new Cell(data, bits, refs.map((r) => cells[r]!));
  }
  return cells[root]!;
}

const bytesFor = (n: number) => Math.max(1, Math.ceil(n.toString(16).length / 2));

/** Writes a bag of cells: one root, no index, no checksum, each distinct cell once (parents before children). */
export function serializeBoc(root: Cell): Uint8Array {
  const order: Cell[] = [];
  const seen = new Map<string, number>();
  const key = (cell: Cell) => Array.from(cell.hash(), (b) => b.toString(16).padStart(2, '0')).join('');
  const visit = (cell: Cell) => {
    if (seen.has(key(cell))) return;
    seen.set(key(cell), -1);
    for (const ref of cell.refs) visit(ref);
    order.push(cell);
  };
  visit(root);
  order.reverse();
  order.forEach((cell, i) => seen.set(key(cell), i));
  const size = bytesFor(order.length);
  const encoded = order.map((cell) => {
    const padded = cell.paddedData();
    const out = [cell.refs.length, Math.ceil(cell.bitLength / 8) + Math.floor(cell.bitLength / 8), ...padded];
    for (const ref of cell.refs) {
      const index = seen.get(key(ref))!;
      for (let i = size - 1; i >= 0; i--) out.push((index >> (8 * i)) & 0xff);
    }
    return out;
  });
  const total = encoded.reduce((n, e) => n + e.length, 0);
  const offsetBytes = bytesFor(total);
  const number = (v: number, n: number) => Array.from({ length: n }, (_, i) => (v >> (8 * (n - 1 - i))) & 0xff);
  return Uint8Array.from([...BOC_MAGIC, size, offsetBytes, ...number(order.length, size), ...number(1, size), ...number(0, size), ...number(total, offsetBytes), ...number(0, size), ...encoded.flat()]);
}
