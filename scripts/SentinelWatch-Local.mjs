// Start the local UI against a managed HTTPS backend. Run from the checkout root.
// No Python imports, service control, enrollment, database access or .env edits.
import fs from 'node:fs'
import path from 'node:path'
import http from 'node:http'
import https from 'node:https'
import { X509Certificate } from 'node:crypto'
import { pathToFileURL } from 'node:url'

const host = '127.0.0.1'
const root = process.cwd()
const ui = path.join(root, 'frontend')
const caFile = process.env.SW_LOCAL_CA_FILE || path.join(
  process.env.ProgramData || 'C:\\ProgramData', 'Cloudflared', 'certs', 'sentinelwatch-root-ca.pem'
)

function port(value, fallback) {
  if (value === undefined) return fallback
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) throw Error('Invalid port.')
  return Number(value)
}

// Classify the previous launch without printing private log lines or connection strings.
function lastFailure() {
  const logPath = path.join(root, 'backend', 'logs', 'launcher.stderr.log')
  let fd
  try {
    fd = fs.openSync(logPath, 'r')
    const bytes = Buffer.alloc(65536)
    const count = fs.readSync(fd, bytes, 0, bytes.length, Math.max(0, fs.fstatSync(fd).size - bytes.length))
    const log = bytes.toString('utf8', 0, count)
    const markers = [
      [/10048|address already in use|only one usage of each socket/i, 'address already in use'],
      [/10013|access permissions/i, 'port access denied'],
      [/ModuleNotFoundError|ImportError/i, 'Python import failure'],
      [/InvalidPasswordError|password authentication failed/i, 'database authentication failed'],
      [/ValidationError|SettingsError/i, 'configuration validation failed'],
      [/migration_failed/i, 'migration check failed'],
    ]
    const hit = markers.find(([pattern]) => pattern.test(log))
    console.log('Previous launcher log:', hit ? hit[1] : 'no recognized failure in the final 64 KiB')
  } catch {
    console.log('Previous launcher log unavailable. Proceeding with live checks.')
  } finally {
    if (fd !== undefined) fs.closeSync(fd)
  }
}

function get(url, ca) {
  return new Promise((resolve, reject) => {
    const transport = ca ? https : http
    const req = transport.get(url, {
      ...(ca ? { ca, rejectUnauthorized: true } : {}),
      agent: false, signal: AbortSignal.timeout(10000),
    }, res => {
      let text = ''
      res.setEncoding('utf8')
      res.on('error', reject)
      res.on('data', chunk => {
        text += chunk
        if (text.length > 262144) res.destroy(Error('Unexpected response size.'))
      })
      res.on('end', () => resolve({ status: res.statusCode, text }))
    })
    req.on('error', reject)
  })
}

async function check(base, endpoint, ca) {
  const { status, text } = await get(base + endpoint, ca)
  const label = (ca ? 'HTTPS backend ' : 'Dashboard proxy ') + endpoint
  let data
  try { data = JSON.parse(text) } catch { throw Error(label + ' returned HTTP ' + status + ' without valid JSON.') }
  if (status !== 200) {
    const checks = data?.detail?.checks ?? data?.checks
    const failed = Array.isArray(checks) ? checks.filter(c => c?.healthy === false)
      .map(c => c.component).filter(c => typeof c === 'string' && /^[a-z_]{1,40}$/i.test(c)) : []
    throw Error(label + ' returned HTTP ' + status + (failed.length ? ' (' + failed.join(', ') + ')' : ''))
  }
  const ok = endpoint === '/health' ? data?.status === 'healthy' :
    data?.status === 'ready' && data?.startup?.ready === true &&
    data.startup.schema_ok === true && data.startup.migration_ok === true
  if (!ok) throw Error(label + ' did not confirm SentinelWatch readiness.')
  console.log(label, 'HTTP 200')
}

async function main() {
  if (!fs.existsSync(path.join(ui, 'vite.config.ts')) ||
      JSON.parse(fs.readFileSync(path.join(ui, 'package.json'), 'utf8')).name !== 'sentinelwatch-frontend') {
    throw Error('Open PowerShell in the SentinelWatch project root and run this command again.')
  }
  const backend = port(process.argv[2], 8001)
  const dashboard = port(process.argv[3], 3000)
  const target = 'https://' + host + ':' + backend
  const local = 'http://' + host + ':' + dashboard
  lastFailure()
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw Error('Restore Node TLS verification before continuing.')
  if (!fs.existsSync(caFile)) throw Error('Public root CA missing. Set SW_LOCAL_CA_FILE to its approved PEM path.')
  const ca = fs.readFileSync(caFile, 'utf8')
  if (/PRIVATE KEY/.test(ca) || !new X509Certificate(ca).ca) throw Error('Expected a public root CA PEM.')
  await check(target, '/health', ca)
  await check(target, '/ready', ca)

  const vitePath = path.join(ui, 'node_modules', 'vite', 'dist', 'node', 'index.js')
  if (!fs.existsSync(vitePath)) throw Error('Vite is missing. Run npm ci in frontend first.')
  // Child process only. Prevent a hosted API override from diverting local sign-in.
  process.env.VITE_API_URL = ''
  process.env.VITE_DEV_API_TARGET = target
  process.env.VITE_DEV_HTTPS_CERT = ''
  process.env.VITE_DEV_HTTPS_KEY = ''
  process.chdir(ui)
  const { createServer } = await import(pathToFileURL(vitePath).href)
  const proxy = Object.fromEntries(['/api', '/health', '/ready', '/ws'].map(prefix => [prefix, {
    target: prefix === '/ws' ? target.replace('https:', 'wss:') : target,
    ws: prefix === '/ws', changeOrigin: true, secure: true, ca,
  }]))
  const server = await createServer({
    root: ui, configFile: path.join(ui, 'vite.config.ts'),
    server: { host, port: dashboard, strictPort: true, open: false, cors: false, proxy },
    logLevel: 'error',
  })
  try {
    if (server.config.env.VITE_API_URL || server.config.server.https) throw Error('Unexpected frontend URL override.')
    await server.listen()
    const page = await get(local + '/')
    if (page.status !== 200 || !page.text.includes('SentinelWatch')) throw Error('Dashboard check failed.')
    await check(local, '/health')
    await check(local, '/ready')
    console.log('Open ' + local + '/login')
    console.log('Keep this terminal open. Ctrl+C closes this dashboard only.')
  } catch (err) {
    await server.close()
    throw err
  }
}

main().catch(err => {
  const code = err.code || ''
  const reason = code === 'ECONNREFUSED' ? 'Backend connection refused. Check SentinelWatch-Backend-Local.' :
    code === 'ABORT_ERR' ? 'Local check timed out after 10 seconds.' :
    /CERT|SELF_SIGNED|ISSUER|TLS|SSL|UNABLE_TO_VERIFY/.test(code) ? 'TLS verification failed (' + code + '). Check the trusted CA and HTTPS listener.' :
    err.message
  console.error('Dashboard startup stopped.', reason)
  process.exitCode = 1
})
