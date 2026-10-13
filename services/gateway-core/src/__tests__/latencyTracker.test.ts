import assert from 'node:assert/strict';

import { latencyTracker, LatencyTracker } from '../utils/latencyTracker.js';

console.log('🧪 Starting AegisGate Latency Tracker Reservoir Tests...\n');

// 1. Verify empty buffer returns all zeros
console.log('--- TEST 1: Empty Buffer Initialization ---');
latencyTracker.reset();
const emptyQuantiles = latencyTracker.getQuantiles();
assert.deepStrictEqual(emptyQuantiles, {
  p50: 0,
  p95: 0,
  p99: 0,
  sampleCount: 0
});
console.log('✅ Empty buffer returns { p50: 0, p95: 0, p99: 0, sampleCount: 0 } passed!');

// 2. Verify record() inserts values and advances pointer
console.log('\n--- TEST 2: Record Insertion & Sample Counting ---');
latencyTracker.reset();
latencyTracker.record(12.5);
latencyTracker.record(25.0);
latencyTracker.record(37.5);

const threeSamples = latencyTracker.getQuantiles();
assert.strictEqual(threeSamples.sampleCount, 3);
assert.strictEqual(threeSamples.p50, 25.0);
assert.strictEqual(threeSamples.p95, 37.5);
assert.strictEqual(threeSamples.p99, 37.5);
console.log('✅ Record inserts values and advances pointer successfully!');

// 3. Verify buffer capacity caps at 1,000 without overflowing memory
console.log('\n--- TEST 3: Capacity Cap at 1,000 Samples & Circular Overwrite ---');
latencyTracker.reset();
// Insert 1,500 samples
for (let i = 1; i <= 1500; i++) {
  latencyTracker.record(i);
}

const cappedQuantiles = latencyTracker.getQuantiles();
assert.strictEqual(cappedQuantiles.sampleCount, 1000);
// In a ring buffer of capacity 1,000, writing 1..1500 means samples are 501..1500
assert.ok(cappedQuantiles.p50 >= 950 && cappedQuantiles.p50 <= 1050, `p50 expected ~1000, got ${cappedQuantiles.p50}`);
console.log('✅ Buffer capacity capped at 1,000 without overflowing memory!');

// 4. Verify accurate percentile calculation for 1..100
console.log('\n--- TEST 4: Accurate Percentile Calculations (1 to 100) ---');
latencyTracker.reset();
for (let i = 1; i <= 100; i++) {
  latencyTracker.record(i);
}

const quantiles100 = latencyTracker.getQuantiles();
assert.strictEqual(quantiles100.sampleCount, 100);
assert.ok(
  quantiles100.p50 === 50 || quantiles100.p50 === 51,
  `Expected p50 to be 50 or 51, got ${quantiles100.p50}`
);
assert.ok(
  quantiles100.p95 === 95 || quantiles100.p95 === 96,
  `Expected p95 to be 95 or 96, got ${quantiles100.p95}`
);
assert.ok(
  quantiles100.p99 === 99 || quantiles100.p99 === 100,
  `Expected p99 to be 99 or 100, got ${quantiles100.p99}`
);
console.log(`✅ Percentiles verified: p50=${quantiles100.p50}, p95=${quantiles100.p95}, p99=${quantiles100.p99}!`);

// 5. Verify invalid numbers (NaN, negative) are rejected
console.log('\n--- TEST 5: Edge Case Invalidation (NaN / Negative) ---');
const prevCount = latencyTracker.getQuantiles().sampleCount;
latencyTracker.record(NaN);
latencyTracker.record(-1.5);
assert.strictEqual(latencyTracker.getQuantiles().sampleCount, prevCount);
console.log('✅ Invalid values correctly rejected!');

// 6. Verify singleton behavior
console.log('\n--- TEST 6: Singleton Instance Consistency ---');
const instanceA = LatencyTracker.getInstance();
const instanceB = LatencyTracker.getInstance();
assert.strictEqual(instanceA, instanceB);
assert.strictEqual(instanceA, latencyTracker);
console.log('✅ Singleton instance verified!');

console.log('\n🎉 ALL LATENCY TRACKER UNIT TESTS PASSED SUCCESSFULLY! 🎉\n');
