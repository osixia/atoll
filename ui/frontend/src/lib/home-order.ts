// Keep saved entries once each, ignore retired entries, append newly added ones.
export function inOrder<T extends string | number>(items: T[], saved: T[]): T[] {
  const available = new Set(items);
  const used = new Set<T>();
  return [...saved, ...items].filter(item => {
    if (!available.has(item) || used.has(item)) return false;
    used.add(item);
    return true;
  });
}

export function moved<T>(items: T[], from: number, to: number): T[] {
  const result = [...items];
  if (from < 0 || to < 0 || from >= items.length || to >= items.length) return result;
  result.splice(to, 0, result.splice(from, 1)[0]);
  return result;
}
