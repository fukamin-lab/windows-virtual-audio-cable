import assert from "node:assert/strict";
import test from "node:test";

import { CableBank, CableRing, DEFAULT_CAPACITY_BYTES, PCM_FORMAT } from "../src/reference/cable-bank.mjs";

function bytes(...values) {
  return Uint8Array.from(values);
}

test("V1 format and 250 ms capacity are fixed", () => {
  assert.deepEqual(PCM_FORMAT, {
    samplesPerSecond: 48_000,
    bitsPerSample: 16,
    channels: 2,
    frameBytes: 4,
  });
  assert.equal(DEFAULT_CAPACITY_BYTES, 48_000);
});

test("one cable returns exactly the whole frames written", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(0, 1, 2, 3, 4, 5, 6, 7));
  assert.deepEqual(cable.read(8), bytes(0, 1, 2, 3, 4, 5, 6, 7));
  assert.equal(cable.snapshot().availableBytes, 0);
});

test("underrun is zero-filled and counted", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(1, 2, 3, 4));
  assert.deepEqual(cable.read(8), bytes(1, 2, 3, 4, 0, 0, 0, 0));
  assert.equal(cable.snapshot().silenceBytes, 4);
});

test("overflow drops the oldest complete frame", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11));
  cable.write(bytes(12, 13, 14, 15, 16, 17, 18, 19));
  assert.deepEqual(
    cable.read(16),
    bytes(4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19),
  );
  assert.equal(cable.snapshot().bytesDropped, 4);
});

test("an oversized write keeps only its newest frames", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(0, 1, 2, 3));
  cable.write(bytes(4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23));
  assert.deepEqual(
    cable.read(16),
    bytes(8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23),
  );
  assert.equal(cable.snapshot().bytesDropped, 8);
});

test("reset clears buffered audio and advances generation", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(1, 2, 3, 4));
  const before = cable.snapshot();
  cable.reset();
  assert.deepEqual(cable.read(4), bytes(0, 0, 0, 0));
  assert.equal(cable.snapshot().generation, before.generation + 1);
});

test("Cable A and Cable B have independent audio and counters", () => {
  const bank = new CableBank({ capacityBytes: 16 });
  assert.notEqual(bank.get("A"), bank.get("B"));

  bank.get("A").write(bytes(1, 1, 1, 1));
  bank.get("B").write(bytes(2, 2, 2, 2));

  assert.deepEqual(bank.get("A").read(4), bytes(1, 1, 1, 1));
  assert.deepEqual(bank.get("B").read(4), bytes(2, 2, 2, 2));
  bank.get("A").reset();
  assert.equal(bank.get("A").snapshot().generation, 2);
  assert.equal(bank.get("B").snapshot().generation, 1);
});

test("copy protection clears buffered audio, rejects writes, and returns silence", () => {
  const cable = new CableRing({ capacityBytes: 16 });
  cable.write(bytes(1, 2, 3, 4));
  cable.setCopyProtected(true);
  assert.throws(
    () => cable.write(bytes(5, 6, 7, 8)),
    /copy-protected audio cannot enter/,
  );
  assert.deepEqual(cable.read(4), bytes(0, 0, 0, 0));
  assert.equal(cable.snapshot().availableBytes, 0);
  assert.equal(cable.snapshot().copyProtected, true);
  assert.equal(cable.snapshot().protectedDropBytes, 4);

  cable.setCopyProtected(false);
  cable.write(bytes(9, 10, 11, 12));
  assert.deepEqual(cable.read(4), bytes(9, 10, 11, 12));
});

test("misaligned input and invalid cable IDs fail closed", () => {
  const bank = new CableBank({ capacityBytes: 16 });
  assert.throws(() => bank.get("A").write(bytes(1, 2)), /whole-frame/);
  assert.throws(() => bank.get("A").read(2), /whole-frame/);
  assert.throws(() => bank.get("C"), /A or B/);
});

test("ring state matches an independent FIFO through overflow, reset, and protection", () => {
  for (const capacityFrames of [1, 2, 3, 4, 7, 16, 12_000]) {
    for (let seed = 1; seed <= 40; seed += 1) {
      let randomState = seed;
      const random = () => {
        randomState ^= randomState << 13;
        randomState ^= randomState >>> 17;
        randomState ^= randomState << 5;
        return randomState >>> 0;
      };
      const capacityBytes = capacityFrames * PCM_FORMAT.frameBytes;
      const bank = new CableBank({ capacityBytes });
      const models = Object.fromEntries(["A", "B"].map(id => [id, {
        fifo: [], capacityBytes, availableBytes: 0, generation: 1,
        bytesAccepted: 0, bytesReadFromCable: 0, bytesDropped: 0,
        protectedDropBytes: 0, silenceBytes: 0, copyProtected: false,
      }]));
      for (let operation = 0; operation < 300; operation += 1) {
        const id = random() % 2 === 0 ? "A" : "B";
        const ring = bank.get(id);
        const model = models[id];
        const action = random() % 100;
        const byteCount = (random() % (Math.min(capacityFrames * 2 + 3, 80) + 1)) * 4;
        if (action < 40) {
          const input = Uint8Array.from({ length: byteCount }, () => random() & 255);
          if (model.copyProtected) {
            assert.throws(() => ring.write(input), /copy-protected/);
            model.protectedDropBytes += byteCount;
          } else {
            ring.write(input);
            model.bytesAccepted += byteCount;
            model.fifo.push(...input);
            if (model.fifo.length > capacityBytes) {
              const overflow = model.fifo.length - capacityBytes;
              model.fifo.splice(0, overflow);
              model.bytesDropped += overflow;
            }
          }
        } else if (action < 80) {
          const expected = new Uint8Array(byteCount);
          const payload = model.copyProtected ? [] : model.fifo.splice(0, byteCount);
          expected.set(payload);
          model.bytesReadFromCable += payload.length;
          model.silenceBytes += byteCount - payload.length;
          assert.deepEqual(ring.read(byteCount), expected,
            `PCM: capacity=${capacityFrames}, seed=${seed}, operation=${operation}, cable=${id}`);
        } else {
          model.fifo = [];
          model.generation += 1;
          if (action < 90) {
            ring.reset();
          } else {
            model.copyProtected = random() % 2 === 0;
            ring.setCopyProtected(model.copyProtected);
          }
        }
        for (const cable of ["A", "B"]) {
          const { fifo, ...expected } = models[cable];
          expected.availableBytes = fifo.length;
          assert.deepEqual(bank.get(cable).snapshot(), expected,
            `state: capacity=${capacityFrames}, seed=${seed}, operation=${operation}, cable=${cable}`);
        }
      }
    }
  }
});

function knownPcm(cable, startFrame, frameCount) {
  const output = new Uint8Array(frameCount * PCM_FORMAT.frameBytes);
  const view = new DataView(output.buffer);
  for (let index = 0; index < frameCount; index += 1) {
    const frame = startFrame + index;
    view.setInt16(index * 4, (frame * 37 + cable * 11) % 64_001 - 32_000, true);
    view.setInt16(index * 4 + 2, (frame * 53 + cable * 97) % 62_001 - 31_000, true);
  }
  return output;
}

for (const active of [["A"], ["B"], ["A", "B"]]) {
  test(`reference transport preserves 10 seconds of PCM content: ${active.join("+")}`, () => {
    const bank = new CableBank();
    const totalFrames = PCM_FORMAT.samplesPerSecond * 10;
    const chunkFrames = [1, 239, 480, 997, 1920, 4096];
    let position = 0;
    let block = 0;
    while (position < totalFrames) {
      const count = Math.min(totalFrames - position, chunkFrames[block % chunkFrames.length]);
      for (const id of active) {
        bank.get(id).write(knownPcm(id === "A" ? 1 : 2, position, count));
      }
      for (const id of ["A", "B"]) {
        const expected = active.includes(id)
          ? knownPcm(id === "A" ? 1 : 2, position, count)
          : new Uint8Array(count * PCM_FORMAT.frameBytes);
        assert.deepEqual(bank.get(id).read(count * PCM_FORMAT.frameBytes), expected);
      }
      position += count;
      block += 1;
    }
    for (const id of ["A", "B"]) {
      const state = bank.get(id).snapshot();
      assert.equal(state.bytesReadFromCable,
        active.includes(id) ? totalFrames * PCM_FORMAT.frameBytes : 0);
      assert.equal(state.availableBytes, 0);
      assert.equal(state.bytesDropped, 0);
      bank.get(id).reset();
      assert.deepEqual(bank.get(id).read(480 * PCM_FORMAT.frameBytes), new Uint8Array(480 * 4));
    }
  });
}
