import { createRequire } from 'node:module'
import path from 'node:path'

const require = createRequire(path.join(process.env.P8_08_FRONTEND_DIR, 'package.json'))
const { defineConfig } = require('vite')
const reactModule = require('@vitejs/plugin-react')
const react = reactModule.default ?? reactModule
const frontendDir = process.env.P8_08_FRONTEND_DIR
const apiTarget = process.env.P8_08_API_TARGET

export default defineConfig({
  root: frontendDir,
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.join(frontendDir, 'src'),
      '@components': path.join(frontendDir, 'src/components'),
      '@pages': path.join(frontendDir, 'src/pages'),
      '@hooks': path.join(frontendDir, 'src/hooks'),
      '@lib': path.join(frontendDir, 'src/lib'),
      '@types': path.join(frontendDir, 'src/types'),
    },
  },
  server: {
    host: '127.0.0.1',
    port: Number(process.env.P8_08_FRONTEND_PORT || 3000),
    strictPort: true,
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true },
      '/health': { target: apiTarget, changeOrigin: true },
      '/ready': { target: apiTarget, changeOrigin: true },
    },
  },
})
