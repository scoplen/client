// SPDX-License-Identifier: Apache-2.0

/** Keeps the newest raw bytes without copying the retained output on every chunk. */
export class RecentOutput {
  private bytes = new Uint8Array();
  private next = 0;
  private size = 0;
  private end = 0;
  private readonly partialEnds = new Map<number, "complete" | "cancelled">();

  get length(): number {
    return this.size;
  }

  append(chunk: Uint8Array, limit: number): void {
    if (!chunk.length) return;
    this.end += chunk.length;
    this.discardEndsBefore(this.end - limit);
    if (chunk.length >= limit) {
      this.bytes = chunk.slice(-limit);
      this.next = 0;
      this.size = limit;
      return;
    }
    const required = Math.min(limit, this.size + chunk.length);
    if (required > this.bytes.length || this.bytes.length > limit) {
      const retained = this.read();
      this.bytes = new Uint8Array(Math.min(limit, Math.max(required, this.bytes.length * 2, 4096)));
      const start = Math.max(0, retained.length + chunk.length - this.bytes.length);
      this.bytes.set(retained.subarray(start));
      this.next = retained.length - start;
    }
    const beforeWrap = Math.min(chunk.length, this.bytes.length - this.next);
    this.bytes.set(chunk.subarray(0, beforeWrap), this.next);
    this.bytes.set(chunk.subarray(beforeWrap), 0);
    this.next = (this.next + chunk.length) % this.bytes.length;
    this.size = required;
  }

  trim(limit: number): void {
    if (this.size <= limit) return;
    this.bytes = this.read().slice(-limit);
    this.size = limit;
    this.next = 0;
    this.discardEndsBefore(this.end - limit);
  }

  // Remember only interrupted codepoints. A raw byte suffix alone could
  // join unrelated subscriptions into a character that was never rendered.
  markPartialEnd(reason: "complete" | "cancelled"): void {
    if (this.size) this.partialEnds.set(this.end, reason);
  }

  private discardEndsBefore(first: number): void {
    if (!this.partialEnds.size) return;
    for (const offset of this.partialEnds.keys()) {
      if (offset > first) break;
      this.partialEnds.delete(offset);
    }
  }

  text(): string {
    const bytes = this.read();
    const decoder = new TextDecoder();
    let text = "";
    let start = 0;
    for (const [offset, reason] of this.partialEnds) {
      const end = offset - (this.end - this.size);
      text += decoder.decode(bytes.subarray(start, end), { stream: reason === "cancelled" });
      if (reason === "cancelled") decoder.decode();
      start = end;
    }
    return text + decoder.decode(bytes.subarray(start));
  }

  read(): Uint8Array {
    if (this.size === 0) return new Uint8Array();
    const first = (this.next - this.size + this.bytes.length) % this.bytes.length;
    const beforeWrap = Math.min(this.size, this.bytes.length - first);
    if (beforeWrap === this.size) return this.bytes.slice(first, first + this.size);
    const retained = new Uint8Array(this.size);
    retained.set(this.bytes.subarray(first));
    retained.set(this.bytes.subarray(0, this.size - beforeWrap), beforeWrap);
    return retained;
  }

  clear(): void {
    this.bytes = new Uint8Array();
    this.next = 0;
    this.size = 0;
    this.end = 0;
    this.partialEnds.clear();
  }
}
