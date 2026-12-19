import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Plus } from 'lucide-react'
import { Button } from '@components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@components/ui/dialog'

export function EnrollAgentHelp() {
  const [open, setOpen] = useState(false)

  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <Plus className="mr-2 h-4 w-4" />
        Enroll Agent
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Enroll a Windows endpoint</DialogTitle>
            <DialogDescription>
              Choose one option and do the steps in order. If SentinelWatch runs on this computer, use Option 1.
              To monitor a different computer, use Option 2.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 text-sm text-muted-foreground">
            <section className="space-y-2 rounded-md border border-border p-3">
              <h3 className="font-semibold text-foreground">Option 1 — This PC (first time setup)</h3>
              <p>Use this when SentinelWatch is installed on the same computer that runs the dashboard.</p>
              <ol className="list-decimal space-y-1 pl-5">
                <li>Open PowerShell in the SentinelWatch folder.</li>
                <li>
                  Run <code className="rounded bg-muted px-1">.\scripts\start.ps1</code>.
                </li>
                <li>The launcher starts the backend, the dashboard, and the local agent. The local agent enrolls this PC automatically.</li>
                <li>Wait a few seconds. This PC appears on the Endpoints page.</li>
              </ol>
              <p className="text-xs">
                You do not need to create a token for this PC. The launcher provisions a local token in <code>.env</code>.
              </p>
            </section>

            <section className="space-y-2 rounded-md border border-border p-3">
              <h3 className="font-semibold text-foreground">Option 2 — Another PC (dashboard token)</h3>
              <p>Use this to monitor a different Windows computer.</p>
              <ol className="list-decimal space-y-1 pl-5">
                <li>
                  <strong className="text-foreground">Step 1:</strong> Open{' '}
                  <Link to="/enrollment-tokens" className="text-primary underline" onClick={() => setOpen(false)}>
                    Enrollment Tokens
                  </Link>{' '}
                  and click <strong className="text-foreground">Create token</strong>. Copy the token. You can see it only once.
                </li>
                <li>
                  <strong className="text-foreground">Step 2:</strong> On the other PC, install SentinelWatch and set these variables
                  before you start the agent:
                  <ul className="list-disc space-y-1 pl-5">
                    <li>
                      <code className="rounded bg-muted px-1">SW_AGENT_BACKEND__URL=http://&lt;backend-address&gt;:8001</code>
                    </li>
                    <li>
                      <code className="rounded bg-muted px-1">SW_AGENT_AGENT__ENROLLMENT_TOKEN=&lt;your token&gt;</code>
                    </li>
                  </ul>
                </li>
                <li>Start the agent. The endpoint appears on this page after it registers.</li>
              </ol>
            </section>

            <p className="rounded-md border border-border bg-muted/40 p-3">
              <strong className="text-foreground">Which one first?</strong> For this PC, run Option 1 now. For another PC, create
              the token first (Step 1), then start the agent on that PC (Step 2).
            </p>
            <p className="rounded-md border border-border bg-muted/40 p-3">
              This local backend listens only on this computer at <code>127.0.0.1:8001</code>. Other computers cannot reach it
              until you configure a trusted network address and secure transport.
            </p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Close
            </Button>
            <Button asChild>
              <Link to="/enrollment-tokens" onClick={() => setOpen(false)}>
                Open Enrollment Tokens
              </Link>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

export default EnrollAgentHelp
