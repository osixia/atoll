// While a snapshot is in flight, further events need only one fresh read
// afterwards. A hidden window catches up when shown. Opening a view or
// changing the lock always goes through now(), even during an older read.
export function snapshotEvents<T>(refresh: () => Promise<T>, hidden: () => boolean) {
  let active: Promise<T> | undefined;
  let pending = false;
  let stopped = false;

  function resume() {
    if (pending && !active && !stopped && !hidden()) void now().catch(() => {});
  }

  function now() {
    pending = false;
    const request = refresh();
    active = request;
    return request.finally(() => {
      if (active !== request) return;
      active = undefined;
      resume();
    });
  }

  return {
    now, resume,
    changed() { pending = true; resume(); },
    stop() { stopped = true; },
  };
}
