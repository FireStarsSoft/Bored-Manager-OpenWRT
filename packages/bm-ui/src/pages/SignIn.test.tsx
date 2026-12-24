import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { useSession } from '../api/session'
import { installRouter } from '../test/router'
import { SignIn } from './SignIn'
import { SignInDialog } from './SignInDialog'

type Jsdom = { reconfigure(options: { url: string }): void }
const dom = (globalThis as { jsdom?: Jsdom }).jsdom

beforeEach(() => {
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
})

afterEach(() => {
  dom?.reconfigure({ url: 'http://localhost:3000/' })
})

function submitWith(password: string) {
  const field = screen.getByLabelText('Password') as HTMLInputElement
  fireEvent.change(field, { target: { value: password } })
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

describe('<SignIn>', () => {
  it('labels both fields, offers root, and marks the password field for the browser\'s password manager', () => {
    render(<SignIn reason={null} />)
    expect(screen.getByLabelText('Login')).toHaveValue('root')
    const password = screen.getByLabelText('Password')
    expect(password).toHaveAttribute('type', 'password')
    expect(password).toHaveAttribute('autocomplete', 'current-password')
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled()
  })

  it('signs in, and the password leaves the field the moment it is sent', async () => {
    installRouter()
    render(<SignIn reason={null} />)
    submitWith('mock')
    expect(screen.getByLabelText('Password')).toHaveValue('')
    await waitFor(() => expect(useSession.getState().sid).toMatch(/^[0-9a-f]{32}$/))
  })

  it('shows a refusal as a sentence next to the form, and puts the cursor back in the password field', async () => {
    installRouter()
    render(<SignIn reason={null} />)
    submitWith('wrong')
    expect(await screen.findByText('The router did not accept that login name and password.')).toBeVisible()
    expect(screen.getByLabelText('Password')).toHaveFocus()
    expect(screen.getByLabelText('Password')).toHaveValue('')
    expect(useSession.getState().sid).toBeNull()
  })

  it('says why it is asking again after a session ended, and keeps the login name', () => {
    useSession.setState({ sid: null, username: 'operator', signedInAt: 0, ended: 'The session ended.' })
    render(<SignInDialog reason="The session ended." />)
    const dialog = screen.getByRole('dialog', { name: 'Sign in again' })
    expect(within(dialog).getByText('The session ended.').closest('[role="alert"]')).not.toBeNull()
    expect(within(dialog).getByLabelText('Login')).toHaveValue('operator')
    expect(within(dialog).getByLabelText('Password')).toHaveFocus()
  })

  it('shows no plain-HTTP warning on this machine itself', () => {
    render(<SignIn reason={null} />)
    expect(screen.queryByText(/plain HTTP/)).toBeNull()
  })

  it('warns on plain HTTP from another host and links the same page over HTTPS', () => {
    expect(dom, 'vitest exposes the jsdom instance as globalThis.jsdom').toBeDefined()
    dom?.reconfigure({ url: 'http://192.168.1.1:8080/bm/#/pppoe' })
    render(<SignIn reason={null} />)
    expect(screen.getByText(/plain HTTP, so the password crosses the network readable/)).toBeVisible()
    expect(screen.getByRole('link', { name: 'Open it over HTTPS instead.' })).toHaveAttribute('href', 'https://192.168.1.1/bm/')
  })
})
