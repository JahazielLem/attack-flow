import { defineConfig } from 'vite'
import { fileURLToPath, URL } from 'node:url'

// Builds the local MCP server (see docs/mcp.md)
export default defineConfig({
  publicDir: false,
  build: {
    ssr: 'tools/mcp/server.ts',
    outDir: 'dist-mcp',
    target: 'node20',
    rollupOptions: {
      output: { entryFileNames: 'server.mjs', inlineDynamicImports: true }
    }
  },
  resolve: {
    alias: {
      '@afb-ai-prompts': fileURLToPath(new URL('../../config/ai-prompts.json', import.meta.url)),
      '@OpenChart': fileURLToPath(new URL('./src/assets/scripts/OpenChart/', import.meta.url)),
      '@': fileURLToPath(new URL('./src', import.meta.url)),
      '~': fileURLToPath(new URL('./', import.meta.url))
    }
  }
})
