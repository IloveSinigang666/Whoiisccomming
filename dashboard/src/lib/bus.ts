type Handler<T = any> = (data: T) => void

const handlers = new Map<string, Set<Handler>>()

export const bus = {
  on<T>(evt: string, fn: Handler<T>): () => void {
    if (!handlers.has(evt)) handlers.set(evt, new Set())
    handlers.get(evt)!.add(fn)
    return () => bus.off(evt, fn)
  },
  off(evt: string, fn: Handler) {
    handlers.get(evt)?.delete(fn)
  },
  emit<T>(evt: string, data: T) {
    handlers.get(evt)?.forEach(fn => fn(data))
  },
}
