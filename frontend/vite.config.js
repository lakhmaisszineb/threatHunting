import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';
export default defineConfig({
    plugins: [react()],
    resolve: {
        alias: {
            '@': path.resolve(import.meta.dirname, './src'),
        },
    },
    build: {
        rollupOptions: {
            output: {
                manualChunks(id) {
                    if (id.includes('node_modules/recharts') || id.includes('node_modules/d3-')) {
                        return 'charts';
                    }
                    if (id.includes('node_modules/react-router-dom') || id.includes('node_modules/react-dom')) {
                        return 'vendor';
                    }
                },
            },
        },
    },
    server: {
        port: 5173,
        proxy: {
            '/api': {
                target: 'http://localhost:8000',
                changeOrigin: true,
                // Si l'API est protégée : THREATHUNT_API_KEY=... npm run dev
                headers: process.env.THREATHUNT_API_KEY
                    ? { 'X-API-Key': process.env.THREATHUNT_API_KEY }
                    : undefined,
            },
        },
    },
});
