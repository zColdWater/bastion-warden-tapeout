// Latest-wins sequencing for async UI handlers (rapid input -> overlapping on-chain eth_calls).
//
// Every begin() supersedes the previous request: its AbortController is aborted (the in-flight RPC
// fetch is cancelled) and its monotonic sequence number is no longer current, so even a response that
// was already on the wire is discarded. A slow, stale result (for example ALLOW for an older input)
// can therefore never overwrite the decision for newer input (for example DENY).
// Isomorphic: Node >= 18 and browsers.

export function createLatest() {
  let seq = 0;
  let ctrl = null;
  const api = {
    /** Start a new request. Aborts the previous in-flight request. Returns a ticket. */
    begin() {
      if (ctrl) ctrl.abort();
      ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      const id = ++seq;
      return { id, signal: ctrl ? ctrl.signal : undefined, isCurrent: () => id === seq };
    },
    /**
     * run(task, apply, onError): task(ticket) -> Promise<result>. apply(result) is called only if no newer
     * request started meanwhile; otherwise the result (or error) is dropped and { stale: true } is returned.
     */
    async run(task, apply, onError) {
      const t = api.begin();
      try {
        const value = await task(t);
        if (!t.isCurrent()) return { id: t.id, stale: true };
        if (apply) apply(value, t);
        return { id: t.id, stale: false, value };
      } catch (error) {
        if (!t.isCurrent()) return { id: t.id, stale: true, error };
        if (!onError) throw error;
        onError(error, t);
        return { id: t.id, stale: false, error };
      }
    },
    /** Sequence number of the newest request. */
    get latest() { return seq; },
  };
  return api;
}

/** An rpc-like object whose requests are bound to an AbortSignal (see createRpc().request opts). */
export function withSignal(rpc, signal) {
  if (!signal) return rpc;
  return { ...rpc, request: (method, params) => rpc.request(method, params, { signal }) };
}
