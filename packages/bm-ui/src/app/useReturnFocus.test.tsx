import { renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

import { useReturnFocus } from './useReturnFocus'

/** Appends one element to the page and returns it. */
function add(html: string): HTMLElement {
  document.body.insertAdjacentHTML('beforeend', html)
  return document.body.lastElementChild as HTMLElement
}

/** What closing the dialog does: the handler gets a cancelable event. True when it stopped Radix's own hand-back. */
function close(returnFocus: (event: Event) => void): boolean {
  const event = new Event('close', { cancelable: true })
  returnFocus(event)
  return event.defaultPrevented
}

afterEach(() => document.body.replaceChildren())

// The page is put in each state by hand, so nothing here waits: on a real page a timer
// decides whether the menu has handed the focus back before the dialog renders.
describe('useReturnFocus', () => {
  it('gives the focus back to the button of a menu that had gone before the dialog rendered (T82)', () => {
    const button = add('<button>Actions</button>')
    const menu = add('<div role="menu"><div role="menuitem" tabindex="-1">Edit</div></div>')
    button.focus()
    menu.querySelector<HTMLElement>('[role="menuitem"]')?.focus()
    menu.remove()
    expect(document.body).toHaveFocus()
    const { result } = renderHook(() => useReturnFocus())
    expect(close(result.current)).toBe(true)
    expect(button).toHaveFocus()
  })

  it('gives the focus back to the button focused when the dialog rendered, not to one focused since', () => {
    const button = add('<button>Create</button>')
    button.focus()
    const { result } = renderHook(() => useReturnFocus())
    add('<button>Elsewhere</button>').focus()
    expect(close(result.current)).toBe(true)
    expect(button).toHaveFocus()
  })

  it('gives the focus back to the button that names the open menu, not to the last one focused', () => {
    const button = add('<button id="actions">Actions</button>')
    add('<button>Elsewhere</button>').focus()
    add('<div role="menu" aria-labelledby="actions"><div role="menuitem" tabindex="-1">Edit</div></div>').querySelector<HTMLElement>('[role="menuitem"]')?.focus()
    const { result } = renderHook(() => useReturnFocus())
    expect(close(result.current)).toBe(true)
    expect(button).toHaveFocus()
  })
})
