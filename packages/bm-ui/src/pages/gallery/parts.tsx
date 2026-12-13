/** The gallery's two layout pieces - a titled section and a labelled sample - and the one-section filter. */
import { createContext, useContext } from 'react'

/**  draws the sections whose title contains "guard" and nothing else - a screen at a time. */
export const Only = createContext<string | null>(null)

export function Section({ title, children }: { title: string; children: React.ReactNode }) {
  const only = useContext(Only)
  if (only && !title.toLowerCase().includes(only.toLowerCase())) return null
  return (
    <section className="flex flex-col gap-3" aria-label={title}>
      <h2 className="text-lg font-semibold">{title}</h2>
      {children}
    </section>
  )
}

export function Sample({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <p className="text-xs text-muted-foreground">{label}</p>
      {children}
    </div>
  )
}
