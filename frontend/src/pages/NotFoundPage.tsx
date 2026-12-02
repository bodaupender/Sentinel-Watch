import { Link, useLocation } from 'react-router-dom'
import { Compass, LayoutDashboard } from 'lucide-react'
import { Button } from '@components/ui/button'
import { Card, CardContent } from '@components/ui/card'

export function NotFoundPage() {
  const location = useLocation()
  return (
    <div className="flex min-h-[60vh] items-center justify-center">
      <Card className="w-full max-w-lg">
        <CardContent className="flex flex-col items-center px-6 py-12 text-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-full bg-primary/10">
            <Compass className="h-7 w-7 text-primary" aria-hidden="true" />
          </div>
          <p className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">404 · Page not found</p>
          <h1 className="mt-2 text-2xl font-semibold">This view does not exist</h1>
          <p className="mt-2 max-w-md text-sm text-muted-foreground">
            No SentinelWatch route matches <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{location.pathname}</code>.
            The address may be out of date or the item may have been removed.
          </p>
          <div className="mt-6 flex flex-wrap justify-center gap-2">
            <Button asChild>
              <Link to="/">
                <LayoutDashboard className="mr-2 h-4 w-4" /> Back to dashboard
              </Link>
            </Button>
            <Button asChild variant="outline">
              <Link to="/alerts">Review alerts</Link>
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}