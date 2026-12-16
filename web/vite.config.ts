import path from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8788',
      '/healthz': 'http://127.0.0.1:8788',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return;
          if (/[/\\]node_modules[/\\](react|react-dom|scheduler)[/\\]/.test(id)) {
            return 'react-vendor';
          }
          if (/[/\\]node_modules[/\\]@tanstack[/\\]react-query[/\\]/.test(id)) {
            return 'query-vendor';
          }
          if (/[/\\]node_modules[/\\]lucide-react[/\\]/.test(id)) {
            return 'icons-vendor';
          }
          if (/[/\\]node_modules[/\\](date-fns|react-day-picker)[/\\]/.test(id)) {
            return 'date-vendor';
          }
        },
      },
    },
  },
});
