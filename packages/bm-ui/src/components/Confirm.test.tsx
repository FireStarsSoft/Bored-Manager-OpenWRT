import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useRef, useState } from 'react'
import { describe, expect, it, vi } from 'vitest'

import { Confirm } from './Confirm'
import { Button } from './ui/button'

function Stop({ onConfirm }: { onConfirm: () => unknown }) {
  return (
    <Confirm
      trigger={<Button type="button">Stop all</Button>}
      title="Stop every session in pool-a?"
      consequence="Stops all 512 sessions of pool-a. Anybody using them loses their connection."
      verb="Stop all"
      onConfirm={onConfirm}
    />
  )
}

describe('Confirm', () => {
  it('names the consequence, repeats the verb on its button, and starts on Cancel', async () => {
    render(<Stop onConfirm={() => undefined} />)
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveAccessibleName('Stop every session in pool-a?')
    expect(dialog).toHaveAccessibleDescription('Stops all 512 sessions of pool-a. Anybody using them loses their connection.')
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus()
    expect(screen.queryByRole('button', { name: /^(OK|Yes|Are you sure\??)$/i })).not.toBeInTheDocument()
  })

  it('runs the change only from its own verb, and closes once the change has settled', async () => {
    let finish: () => void = () => undefined
    const onConfirm = vi.fn(() => new Promise<void>((resolve) => (finish = resolve)))
    render(<Stop onConfirm={onConfirm} />)
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }))
    await screen.findByRole('alertdialog')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(onConfirm).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }))
    await screen.findByRole('alertdialog')
    const verb = screen.getAllByRole('button', { name: 'Stop all' }).at(-1)!
    fireEvent.click(verb)
    expect(onConfirm).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: 'Working…' })).toBeDisabled()
    await act(async () => finish())
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
  })

  it('stays open when the change answers false, so its failure can be said beside the verb', async () => {
    const onConfirm = vi.fn(async () => false)
    render(<Stop onConfirm={onConfirm} />)
    fireEvent.click(screen.getByRole('button', { name: 'Stop all' }))
    await screen.findByRole('alertdialog')
    await act(async () => {
      fireEvent.click(screen.getAllByRole('button', { name: 'Stop all' }).at(-1)!)
    })
    expect(onConfirm).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('alertdialog')).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Stop all' }).at(-1)).toBeEnabled()
  })

  it('opens from the page when controlled, and hands focus back to the control it names', async () => {
    function Page() {
      const [open, setOpen] = useState(false)
      const back = useRef<HTMLButtonElement>(null)
      return (
        <>
          <Button ref={back} type="button" onClick={() => setOpen(true)}>
            Row actions
          </Button>
          <Confirm open={open} onOpenChange={setOpen} returnFocus={back} title="Delete it?" consequence="Deletes the snapshot taken at 10:00." verb="Delete" onConfirm={() => undefined} />
        </>
      )
    }
    render(<Page />)
    fireEvent.click(screen.getByRole('button', { name: 'Row actions' }))
    await screen.findByRole('alertdialog', { name: 'Delete it?' })
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Row actions' })).toHaveFocus()
  })
})
