import { defineConfig, loadEnv, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { existsSync, readFileSync } from 'node:fs'
import path from 'path'
import type { ServerResponse } from 'http'
import { buildSecurityHeaders, type SecurityHeaderMode } from './src/lib/securityHeaders'

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, __dirname, 'VITE_')
  // The running backend uses direct TLS by default. Never disable certificate
  // verification in the proxy: trust the issuing CA through Node's standard
  // NODE_EXTRA_CA_CERTS environment variable instead.
  const API_TARGET = env.VITE_DEV_API_TARGET || 'https://127.0.0.1:8001'
  const WS_TARGET = API_TARGET.replace(/^http/, 'ws')
  const apiOrigins = env.VITE_API_URL ? [env.VITE_API_URL] : []

  // Optional local HTTPS for the dev and preview servers. Both files must be
  // supplied together; certificates/keys stay outside the repository.
  const httpsCertPath = env.VITE_DEV_HTTPS_CERT
  const httpsKeyPath = env.VITE_DEV_HTTPS_KEY
  if (Boolean(httpsCertPath) !== Boolean(httpsKeyPath)) {
    throw new Error('Set both VITE_DEV_HTTPS_CERT and VITE_DEV_HTTPS_KEY, or neither.')
  }
  const https =
    httpsCertPath && httpsKeyPath
      ? (() => {
          const certPath = path.resolve(__dirname, httpsCertPath)
          const keyPath = path.resolve(__dirname, httpsKeyPath)
          if (!existsSync(certPath) || !existsSync(keyPath)) {
            throw new Error('VITE_DEV_HTTPS_CERT/VITE_DEV_HTTPS_KEY point to a missing file.')
          }
          return {
            cert: readFileSync(certPath),
            key: readFileSync(keyPath),
          }
        })()
      : undefined

  const writeHeaders = (response: ServerResponse, target: SecurityHeaderMode) => {
    for (const [name, value] of Object.entries(buildSecurityHeaders({ mode: target, apiOrigins }))) {
      response.setHeader(name, value)
    }
  }

  /**
   * WP-09 (SW-401): the SPA host is the only component that can deliver a policy
   * to the browser, and this repository ships no production web server — the
   * documented deployment is nginx. Installing the same policy on the dev and
   * preview servers is what makes it verifiable locally, and keeps the nginx
   * sample in `docs/deployment/FRONTEND_DEPLOYMENT.md` honest.
   */
  const securityHeadersPlugin: Plugin = {
    name: 'sentinelwatch-security-headers',
    configureServer(server) {
      server.middlewares.use((_request, response, next) => {
        writeHeaders(response, 'development')
        next()
      })
    },
    configurePreviewServer(server) {
      server.middlewares.use((_request, response, next) => {
        writeHeaders(response, 'production')
        next()
      })
    },
  }

  return {
    plugins: [react(), securityHeadersPlugin],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
        '@components': path.resolve(__dirname, './src/components'),
        '@pages': path.resolve(__dirname, './src/pages'),
        '@hooks': path.resolve(__dirname, './src/hooks'),
        '@lib': path.resolve(__dirname, './src/lib'),
        '@types': path.resolve(__dirname, './src/types'),
      },
    },
    server: {
      port: 3000,
      // Local-only by default; opt into external preview access explicitly.
      host: env.VITE_DEV_HOST || '127.0.0.1',
      ...(https ? { https } : {}),
      ...(env.VITE_DEV_ALLOWED_HOSTS
        ? { allowedHosts: env.VITE_DEV_ALLOWED_HOSTS.split(',').map((host) => host.trim()).filter(Boolean) }
        : {}),
      proxy: {
        '/api': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/health': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/ready': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/ws': {
          target: WS_TARGET,
          ws: true,
        },
      },
    },
    preview: {
      port: 4173,
      host: '127.0.0.1',
      ...(https ? { https } : {}),
      proxy: {
        '/api': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/health': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/ready': {
          target: API_TARGET,
          changeOrigin: true,
        },
        '/ws': {
          target: WS_TARGET,
          ws: true,
        },
      },
    },
    build: {
      outDir: 'dist',
      sourcemap: true,
      rollupOptions: {
        output: {
          manualChunks: {
            vendor: ['react', 'react-dom', 'react-router-dom'],
            query: ['@tanstack/react-query'],
            table: ['@tanstack/react-table'],
            charts: ['recharts'],
            icons: ['lucide-react'],
            forms: ['react-hook-form', '@hookform/resolvers', 'zod'],
          },
        },
      },
    },
  }
})
