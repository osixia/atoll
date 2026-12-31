import { useEffect } from 'react';

// How many dialogs darken this window. The full one tells it to the veil,
// which paints the strip above it, in place of the bar (App, Veil).
let count = 0;
let told: ((open: boolean) => void) | undefined;

// One dialog, for as long as its content shows.
export function OpenQuestion() {
  useEffect(() => {
    if (++count === 1) told?.(true);
    return () => { if (--count === 0) told?.(false); };
  }, []);
  return null;
}

// Tells follow now, then at each change, until the returned function is called.
export function followQuestions(follow: (open: boolean) => void): () => void {
  told = follow;
  follow(count > 0);
  return () => { if (told === follow) told = undefined; };
}
