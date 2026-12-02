import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

// Development API target. Override with VITE_DEV_API_TARGET when the backend
// runs on a non-default port (scripts/dev-start.sh uses 8000, while the
// local Windows launcher uses 8001).
const API_TARGET = process.env.VITE_DEV_API_TARGET || 'http://127.0.0.1:8001'
const WS_TARGET = API_TARGET.replace(/^http/, 'ws')

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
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
    // Bind all interfaces so the app is reachable through the preview proxy.
    host: '0.0.0.0',
    // Allow sandbox/proxy preview hosts in development.
    allowedHosts: true,
    proxy: {
      '/api': {
        target: API_TARGET,
        changeOrigin: true,
        secure: false,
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
})
