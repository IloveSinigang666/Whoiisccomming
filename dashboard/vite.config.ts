import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  // served under /app/ — nginx serves the landing page at /
  base: '/app/',
  server: { port: 3000 },
})
