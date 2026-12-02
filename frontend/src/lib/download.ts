import api from '@lib/api'

/**
 * Download an authenticated API resource. Using window.open()/anchor href
 * bypasses the axios Authorization header, so it must go through the API
 * client instead.
 */
export async function downloadApiFile(path: string, filename: string): Promise<void> {
  const response = await api.get(path, { responseType: 'blob' })
  const blob = response.data instanceof Blob ? response.data : new Blob([response.data])
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}