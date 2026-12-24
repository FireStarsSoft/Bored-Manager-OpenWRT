import { afterEach, describe, expect, it, vi } from 'vitest'

import vi_json from './vi.json'
import { format, N_, preferredLanguage, setLanguage, t, useLanguage } from './t'

afterEach(async () => {
  await setLanguage('en')
  window.localStorage.clear()
})

describe('format()', () => {
  it('fills %s and %d in order, keeps a %% as one sign, and leaves a placeholder with no argument showing', () => {
    expect(format('%s of %d', ['bm-agent', 3.9])).toBe('bm-agent of 3')
    expect(format('100%% of %s', ['it'])).toBe('100% of it')
    expect(format('%s and %s', ['one'])).toBe('one and %s')
  })
})

describe('t()', () => {
  it('is the English sentence itself until a catalogue is loaded', () => {
    expect(t('Sign in')).toBe('Sign in')
    expect(t('Install %s', 'PPPoE support')).toBe('Install PPPoE support')
    expect(N_('Sign in')).toBe('Sign in')
  })

  it('reads the Vietnamese catalogue once it is chosen, and remembers the choice', async () => {
    await setLanguage('vi')
    expect(useLanguage.getState().language).toBe('vi')
    expect(document.documentElement.lang).toBe('vi')
    expect(t('Sign in')).toBe(vi_json['Sign in'])
    expect(t('Install %s', 'PPPoE support')).toBe('Cài PPPoE support')
    expect(window.localStorage.getItem('bm-ui.language')).toBe('vi')
  })

  it('falls back to English for a key with no Vietnamese', async () => {
    await setLanguage('vi')
    expect(t('A sentence no catalogue has')).toBe('A sentence no catalogue has')
  })
})

describe('preferredLanguage()', () => {
  it('takes the stored choice first, then the browser\'s own list, then English', () => {
    window.localStorage.setItem('bm-ui.language', 'vi')
    expect(preferredLanguage()).toBe('vi')
    window.localStorage.clear()
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['vi-VN', 'en-US'])
    expect(preferredLanguage()).toBe('vi')
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(['fr-FR'])
    expect(preferredLanguage()).toBe('en')
  })
})
