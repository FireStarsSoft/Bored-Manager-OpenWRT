// Copied from the desktop app (BoredManager-Main, src/components/ui/skeleton.tsx, app 0.7.0)
// at T76 and owned here from then on (the UI contract).
import { cn } from "@/lib/utils"

function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="skeleton"
      className={cn("animate-pulse rounded-md bg-muted", className)}
      {...props}
    />
  )
}

export { Skeleton }
