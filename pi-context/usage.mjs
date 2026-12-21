// Usage is independent of the verdict. Never persist response text, evidence
// or provider extensions with the counters, including on an invalid verdict.
export function usageMeter(model, raw) {
  if (!raw) return;
  const fields = ['input', 'output', 'cacheRead', 'cacheWrite'];
  const usage = {};
  for (const field of fields) {
    const count = raw[field] ?? 0;
    if (!Number.isSafeInteger(count) || count < 0) return;
    usage[field] = count;
  }
  usage.totalTokens = Object.values(usage).reduce((sum, value) => sum + value, 0);
  if (!usage.totalTokens) return;
  const costs = [...fields, 'total'];
  if (raw.cost && costs.every(key => Number.isFinite(raw.cost[key]) && raw.cost[key] >= 0))
    usage.cost = Object.fromEntries(costs.map(key => [key, raw.cost[key]]));
  return {provider:model.provider, model:model.id, usage};
}
