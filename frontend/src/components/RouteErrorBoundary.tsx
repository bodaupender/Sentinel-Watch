import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, RotateCw } from 'lucide-react'
import { Button } from '@components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@components/ui/card'

interface RouteErrorBoundaryProps {
  children: ReactNode
  title?: string
}

interface RouteErrorBoundaryState {
  error: Error | null
}

/**
 * Contains a rendering exception to the routed outlet so the application shell
 * (navigation, authentication state, header) stays usable.
 *
 * The failure is always reported to the console — the boundary must not hide it.
 * `Layout` gives this component a key of the current pathname, so navigating away
 * from a broken route clears the error without a full application reload.
 */
export class RouteErrorBoundary extends Component<RouteErrorBoundaryProps, RouteErrorBoundaryState> {
  state: RouteErrorBoundaryState = { error: null }

  static getDerivedStateFromError(error: Error): RouteErrorBoundaryState {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('[RouteErrorBoundary] route render failed', error, info.componentStack)
  }

  private reset = () => this.setState({ error: null })

  render() {
    const { error } = this.state
    if (!error) return this.props.children

    return (
      <div role="alert" className="space-y-4">
        <Card className="border-destructive/40">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-destructive">
              <AlertTriangle className="h-5 w-5" />
              {this.props.title ?? 'This page could not be displayed'}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm text-muted-foreground">
              The rest of the application is still available. Try again, or open another page from the
              navigation. The failure was written to the browser console.
            </p>
            <p className="rounded bg-muted px-2 py-1 font-mono text-xs text-muted-foreground">
              {error.message || String(error)}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" size="sm" onClick={this.reset}>
                <RotateCw className="mr-2 h-4 w-4" /> Try again
              </Button>
              <Button variant="ghost" size="sm" asChild>
                <Link to="/">Back to dashboard</Link>
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    )
  }
}
