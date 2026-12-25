import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Toaster } from 'sonner'
import App from './App'
import { useAuthStore } from './hooks/useAuthStore'
import { installGlobalErrorHandlers } from './lib/errorReporter'
import './index.css'

// WP-09: failures outside React's render tree (event handlers, timers, rejected
// promises) are otherwise invisible to the console an analyst reads.
installGlobalErrorHandlers()

// Create QueryClient with default settings
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000, // 30 seconds
      gcTime: 5 * 60_000, // 5 minutes
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

// A fresh identity or workspace must never inherit previous query results.
useAuthStore.subscribe((next, previous) => {
  if (next.user?.id !== previous.user?.id || next.selectedOrganizationId !== previous.selectedOrganizationId) {
    queryClient.clear()
  }
})

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
        <Toaster position="top-right" />
      </BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>,
)
