export interface LatencyQuantiles {
  p50: number;
  p95: number;
  p99: number;
  sampleCount: number;
}

export class LatencyTracker {
  private static instance: LatencyTracker;
  private readonly capacity: number = 1000;
  private readonly buffer: Float32Array;
  private pointer: number = 0;
  private size: number = 0;

  private constructor() {
    this.buffer = new Float32Array(this.capacity);
  }

  public static getInstance(): LatencyTracker {
    if (!LatencyTracker.instance) {
      LatencyTracker.instance = new LatencyTracker();
    }
    return LatencyTracker.instance;
  }

  /**
   * Record a request duration in milliseconds.
   * O(1) constant time write operation.
   */
  public record(durationMs: number): void {
    if (!Number.isFinite(durationMs) || durationMs < 0) return;
    this.buffer[this.pointer] = durationMs;
    this.pointer = (this.pointer + 1) % this.capacity;
    if (this.size < this.capacity) {
      this.size++;
    }
  }

  /**
   * Compute rolling percentiles over active reservoir samples.
   * Sorts at most 1,000 floats (takes < 0.05ms).
   */
  public getQuantiles(): LatencyQuantiles {
    if (this.size === 0) {
      return { p50: 0, p95: 0, p99: 0, sampleCount: 0 };
    }

    const activeSamples = Array.from(this.buffer.subarray(0, this.size)).sort((a, b) => a - b);
    const count = activeSamples.length;

    const getPercentile = (pct: number): number => {
      const idx = Math.min(count - 1, Math.floor(count * pct));
      const sample = activeSamples[idx];
      return sample !== undefined ? Number(sample.toFixed(2)) : 0;
    };

    return {
      p50: getPercentile(0.50),
      p95: getPercentile(0.95),
      p99: getPercentile(0.99),
      sampleCount: count,
    };
  }

  public reset(): void {
    this.pointer = 0;
    this.size = 0;
  }
}

export const latencyTracker = LatencyTracker.getInstance();
