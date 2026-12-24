import { Download } from 'lucide-react'

import { refreshAgent } from '../../app/agent'
import { installReader } from '../../app/installs'
import { isRunning, startJob, useJob, type JobSnapshot } from '../../app/jobs'
import { Confirm } from '../../components/Confirm'
import { Button } from '../../components/ui/button'
import { t } from '../../i18n/t'

export type PackageGroup = { key: string; title: string; packages: readonly string[]; purpose?: string }

/** The job id of one group's install - one per group, so two cards offering the same group show the same job. */
export const installJobId = (group: string) => `install-${group}`

/**
 * One readiness group's Install (design §6b: installs as jobs, F03). The
 * confirmation names the packages, because it runs `apk` on the router; the
 * job is the group's packages installed one after another through
 * `install_package` and watched through `install_status`, in the shell's job
 * dock, so it survives leaving the page. While it runs the button says so and
 * stays pressed down, wherever the group is offered. `onSettled` is how the
 * card that offered it asks its question again.
 */
export function GroupInstall({ group, onSettled, size = 'sm' }: { group: PackageGroup; onSettled?: (snapshot: JobSnapshot) => void; size?: 'sm' | 'default' }) {
  const id = installJobId(group.key)
  const running = isRunning(useJob(id))
  const title = t('Install %s', group.title)
  return (
    <Confirm
      trigger={
        <Button type="button" variant="outline" size={size} disabled={running} aria-busy={running || undefined}>
          <Download aria-hidden="true" />
          {running ? t('Installing…') : title}
        </Button>
      }
      title={t('Install %s on the router?', group.title)}
      consequence={t(
        'Installs %s with apk, after refreshing the package index once. It takes a minute or two; the job stays on screen while it runs, even if you leave this page.',
        group.packages.join(', ')
      )}
      verb={t('Install')}
      destructive={false}
      onConfirm={() =>
        startJob(id, title, installReader(group.packages), (snapshot) => {
          void refreshAgent()
          onSettled?.(snapshot)
        })
      }
    />
  )
}
