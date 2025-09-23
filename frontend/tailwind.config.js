/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,jsx,ts,tsx}"
  ],
  theme: {
    extend: {
      colors: {
        primary: "#041744ff",   // dark navy
        accent: "#06b6d4",    // cyan accent
        danger: "#de2727ff",    // red for critical
        success: "#0aff64ff",   // green for safe
        warning: "#f59e0b"    // amber for medium
      }
    }
  },
  plugins: []
};
