// Safe example: values are provided at runtime.
export const apiKey = process.env.API_KEY;
export function parseCount(input: unknown): number {
  if (typeof input !== 'number') throw Error('Invalid number');
  return Math.max(0, input);
}
