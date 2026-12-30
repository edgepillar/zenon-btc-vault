// What the tests with random worlds draw. A seed always leads to the same world.
export function draws(seed: number) {
  let state = seed
  // mulberry32
  const draw = () => {
    state = state + 0x6d2b79f5 | 0
    let mixed = Math.imul(state ^ state >>> 15, 1 | state)
    mixed = mixed + Math.imul(mixed ^ mixed >>> 7, 61 | mixed) ^ mixed
    return ((mixed ^ mixed >>> 14) >>> 0) / 2 ** 32
  }
  return { chance: (part: number) => draw() < part, below: (count: number) => Math.floor(draw() * count) }
}

// The seeds of a test's worlds: `count` of them, or as many as the variable `WORLDS` says, from 1 on or from `FIRST`.
export const seeds = (count: number): number[] =>
  Array.from({ length: Number(process.env.WORLDS ?? count) }, (_, at) => at + Number(process.env.FIRST ?? 1))
