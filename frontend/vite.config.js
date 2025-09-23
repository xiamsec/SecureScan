// frontend/vite.config.js
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev mode: সব API কল same-origin `/api/...` এ যাবে,
// নিচের proxy সেগুলোকে http://localhost:8000-এ ফরোয়ার্ড করবে।
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: { "@": "/src" }, // import "@/..." কাজ করবে
  },
  server: {
    port: 5173,
    open: true,
    strictPort: false,
    host: "localhost",
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true,
        secure: false,
         ws: true,
      },
    },
  },
  // প্রোডাকশন বিল্ড সেটিংস (ঐচ্ছিক)
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
