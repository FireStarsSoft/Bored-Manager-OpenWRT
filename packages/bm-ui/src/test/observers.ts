/**
 * A driven IntersectionObserver for jsdom, which has none: every observer a
 * component makes is recorded, and `intersect(element)` tells the ones
 * watching `element` that it scrolled into view - the way a test reaches a
 * combobox's load-more sentinel without a layout engine.
 */
type Watcher = { callback: IntersectionObserverCallback; targets: Set<Element>; observer: IntersectionObserver }

let watchers: Watcher[] = []

class DrivenObserver {
  private readonly watcher: Watcher

  constructor(callback: IntersectionObserverCallback) {
    this.watcher = { callback, targets: new Set(), observer: this as unknown as IntersectionObserver }
    watchers.push(this.watcher)
  }

  observe(target: Element) {
    this.watcher.targets.add(target)
  }

  unobserve(target: Element) {
    this.watcher.targets.delete(target)
  }

  disconnect() {
    this.watcher.targets.clear()
    watchers = watchers.filter((one) => one !== this.watcher)
  }

  takeRecords() {
    return []
  }

  readonly root = null
  readonly rootMargin = '0px'
  readonly thresholds = [0]
}

if (typeof window !== 'undefined') {
  window.IntersectionObserver = DrivenObserver as unknown as typeof IntersectionObserver
}

/** Tells every observer watching `element` (or something inside it) that it is now in view. Returns how many were told. */
export function intersect(element: Element): number {
  let told = 0
  for (const watcher of [...watchers]) {
    for (const target of watcher.targets) {
      if (target === element || element.contains(target) || target.contains(element)) {
        const entry = { target, isIntersecting: true, intersectionRatio: 1 } as unknown as IntersectionObserverEntry
        watcher.callback([entry], watcher.observer)
        told++
      }
    }
  }
  return told
}

export function resetObservers(): void {
  watchers = []
}
