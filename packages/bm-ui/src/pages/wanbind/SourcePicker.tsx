import type { Option } from '../../components/PagedCombobox'
import { PagedCombobox } from '../../components/PagedCombobox'
import { t } from '../../i18n/t'
import type { InstanceRow } from '../../app/wanbind'

/** The filter's choices: every binding, the hand-placed ones, then each instance. */
export function sourceOptions(instances: readonly InstanceRow[]): Option[] {
  return [
    { value: '', label: t('All bindings') },
    { value: 'manual', label: t('By hand'), hint: t('bindings placed by hand') },
    ...instances.map((one) => ({ value: one.id, label: one.id, hint: one.config.name || one.config.lan }))
  ]
}

/** How the filter names what it is narrowed to, in a sentence ("Nothing matched instance home"). */
export function sourceLabel(source: string): string {
  return source === 'manual' ? t('the hand-placed bindings') : t('instance %s', source)
}

/**
 * The bindings page's one filter (design T79: "a paged table with an
 * instance filter") - every binding, the hand-placed ones, or one instance's -
 * a searchable picker, since a router can carry more instances than a plain
 * list reads well (the UI contract: a list that can pass about twenty items is a
 * combobox). The list is the `info` already in hand, paged here.
 */
export function SourcePicker({ value, instances, onChange }: { value: string; instances: readonly InstanceRow[]; onChange: (value: string) => void }) {
  const options = sourceOptions(instances)
  const chosen = options.find((one) => one.value === value)
  return (
    <PagedCombobox
      className="w-full sm:w-72"
      label={t('Show')}
      value={value}
      valueLabel={chosen?.label ?? value}
      onChange={(next) => onChange(next)}
      load={async ({ filter, offset, limit }) => {
        const needle = filter.trim().toLowerCase()
        const kept = needle ? options.filter((one) => `${one.label} ${one.hint ?? ''}`.toLowerCase().includes(needle)) : options
        return { ok: true, data: { options: kept.slice(offset, offset + limit), total: kept.length } }
      }}
      placeholder={t('All bindings')}
      searchLabel={t('Search the instances')}
      emptyText={(query) => t('No instance matches “%s”.', query)}
    />
  )
}
